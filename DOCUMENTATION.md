# anubee — technical documentation

Maintainer-facing notes on how anubee is put together, how each engine works, the
trace schema, the MCP server, and the roadmap for consolidating duplicated code.
For user-facing build/usage instructions see [README.md](README.md).

anubee is the merger of two previously separate tools — a kprobe syscall tracer
(formerly *heimdall*) and a uprobe function tracer (formerly *anubee-tracer*) — into
one binary with a shared build, a type-discriminated trace schema, and one MCP
server. The syscalls engine now uses `ANUBEE_*` naming and `syscalls.*` source files
(rename completed).

See also:
- [`docs/getting-started.md`](docs/getting-started.md): prerequisites, build, deploy
- [`docs/engines.md`](docs/engines.md): which subcommand to pick, full flag reference
- [`docs/probe-specs.md`](docs/probe-specs.md): the probe-spec grammar shared by every engine
- [`docs/analyzers.md`](docs/analyzers.md): `anubee mod`'s built-in analyzers
- [`docs/reading-traces.md`](docs/reading-traces.md): output formats, the coverage record
- [`docs/mcp.md`](docs/mcp.md): querying a trace (or driving a live device) from Claude

---

## 1. Architecture

```mermaid
flowchart TD
    anubee["anubee — single static aarch64 binary"]
    main["src/main.c — subcommand dispatch"]
    syscalls["syscalls — src/syscalls/<br/>kprobe syscall engine<br/>+ own BPF skeleton"]
    funcs["funcs — src/funcs/<br/>uprobe function engine<br/>+ own BPF skeleton"]
    lib["lib — src/lib/<br/>kprobe lib-load engine<br/>+ own BPF skeleton"]
    dump["dump — src/dump/<br/>kprobe live-mem dump engine<br/>+ own BPF skeleton"]
    correlate["correlate — src/correlate/<br/>uprobe + span-gated do_el0_svc kprobe<br/>(LOUD) + own BPF skeleton"]
    tracecmd["trace — src/trace/<br/>coordinator: drives syscalls+funcs+lib<br/>from one launch (LOUD if funcs used, no own BPF)"]
    mod["mod — src/modules/<br/>analyzer dispatcher (proc-event · execve · prop-read)<br/>each analyzer owns its own BPF skeleton"]
    common["src/common — shared core<br/>lib_trace (mmap/maps/'[lib]') · proc_mem · launch (UID/spawn)<br/>probe_resolve (spec→target) · span_stack.bpf.h (per-tid spans)<br/>emit (JSON serializer + anubee_sink file output)<br/>runtime.h (stop/drops/rb-poll) · uid_filter.bpf.h (BPF UID gating)<br/>maps (shared /proc/&lt;pid&gt;/maps line parser — all 6 consumers)<br/>symbolize (call-stack resolver: dynsym/debugdata/JIT/vDSO/APK · LRU-bounded · PROC_EXIT-flushed)<br/>stack_snapshot (shared BPF snapshot + JSON emitter — used by syscalls + funcs)<br/>dwarf + cfi_unwind (DWARF .debug_frame parser + CFI rule interpreter)<br/>cfi_unwind_snapshot (CFI-unwind a frozen snapshot across modules; emits cfi_stack records)"]
    trace["JSONL trace"]
    mcp["host: tools/anubee-mcp (DuckDB + MCP)"]

    anubee --> main
    main --> syscalls
    main --> funcs
    main --> lib
    main --> dump
    main --> correlate
    main --> tracecmd
    main --> mod
    tracecmd --> syscalls
    tracecmd --> funcs
    tracecmd --> lib
    syscalls --> common
    funcs --> common
    lib --> common
    dump --> common
    correlate --> common
    mod --> common
    common --> trace
    trace --> mcp
```

- **One binary, seven subcommands, selected by `argv[1]`.** `main()` calls the
  matching entry (`cmd_syscalls` / `cmd_funcs` / `cmd_lib` / `cmd_dump` /
  `cmd_correlate` / `cmd_trace` / `cmd_mod`), passing the remaining argv so each
  keeps its own argument parser unchanged. Five are single-BPF engines (each owns
  one BPF object); `mod` dispatches to per-analyzer BPF objects (each analyzer owns
  its own skeleton — see §6.6); `trace` owns no BPF object — it is a coordinator
  that drives the `syscalls` and `funcs` engines together from one app launch
  (see §6.5).
- **Each engine loads only its own BPF object.** The stealthy syscall engine can
  run without the detectable uprobe engine ever touching the target. The engines
  are *not* fused into a single always-on pass (see §9).
- **The kernel-side gate filter is shared, not duplicated.** `src/common/uid_filter.bpf.h`
  defines the `target_uids` BPF HASH-set map and `uid_matches()`. The parallel
  `src/common/pid_filter.bpf.h` defines the `target_pids` map (keyed by TGID) and
  `pid_matches()`. Every engine gates on `uid_matches() || pid_matches()`, so a UID-launch
  or a PID-attach run is a pure map-population choice with no BPF recompile. The HASH-set
  shape accommodates multi-UID gating (needed by `funcs`, which can trace several PIDs with
  distinct UIDs) at no extra cost for single-UID callers; the detectability firewall (§9) is
  preserved because each engine still compiles its own BPF object. See [Attach modes](#attach-modes-launch--p-vs-pid--p).
- **Library-load tracing is shared, not duplicated.** The mmap/munmap capture,
  `/proc/<pid>/maps` full-path resolution, and the `[lib]` text/JSONL emitter live
  once in `src/common/lib_trace.*` and are used by all five engines. The BPF probe
  is *source*-shared (`#include`d into each engine's own skeleton, preserving the
  per-engine-BPF firewall); the userspace half is linked once as `common.part.o`,
  exporting only its `anubee_libtrace_*` API. See §9.
- **Engine-runtime plumbing is shared, not duplicated.** `src/common/runtime.{c,h}`
  provides `anubee_install_stop_handler` (2-stage SIGINT/SIGTERM → flag/`_exit(130)`),
  `anubee_drops_report` (unified teardown tally), `anubee_round_pow2` (BPF ring sizing),
  and the BPF-dependent inline helpers `anubee_libbpf_quiet` / `anubee_drops_read` /
  `anubee_rb_poll_until` / `anubee_rb_poll_until_cb` (all gated on `__LIBBPF_LIBBPF_H` so
  the header is host-testable without libbpf). `anubee_rb_poll_until_cb` is the shared
  ring-buffer poll loop used by all five engines: it accepts an optional per-iteration
  tick callback for periodic work (e.g. the `syscalls` drops report) and returns the
  final poll error. `anubee_rb_poll_until` is the no-callback wrapper used by the three
  simple engines (`lib`/`dump`/`correlate`).
- **The decoupled drain queue is shared, not duplicated.** `src/common/evqueue.{c,h}`
  provides `struct anubee_evq` — a SPSC byte ring with `[4-byte len][payload]` framing,
  cond-var handoff, and a `dropped` counter. Both the `syscalls` and `funcs` engines
  use it to decouple the ring-buffer drain thread from the heavy per-event work
  (symbolization, JSON emit). The kernel ring stays empty; bursts are absorbed in RAM.
- **The call-stack symbolizer is shared, not duplicated.** `src/common/symbolize.{c,h}`
  implements `sym_resolve(pid, addr, out, sz)` and `sym_flush_pid(pid)`, used by
  both `syscalls` (backtrace JSON) and `funcs` (console stack frames). Resolution
  sources: `.dynsym` / `.symtab` / `.gnu_debugdata` (LZMA mini-debug-info, covers
  most Android system libraries and `dex2oat`-compiled app code); ART/JIT method
  names via `__jit_debug_descriptor` over `/proc/<pid>/mem`; vDSO `.dynsym`; and
  APK-embedded stored `.so` display names (ZIP central-dir parse). The
  central-directory cache exposes member accessors (`apk_so_count`,
  `apk_so_get`, `apk_so_at`) and holds up to 512 members per APK across 16
  cached APKs. The `syscalls` and `funcs` engines keep an event-sourced maps
  model per (engine, pid): it is seeded once from `/proc/<pid>/maps` and then
  changed by the library map/unmap events in stream order, with retired lines
  kept so every event resolves against the mappings valid when it happened (see
  "Event-sourced maps" below). Other callers use the live per-pid snapshot cache
  (binary search, throttled refresh). Models and snapshots share one pool
  **bounded** at `PM_MAX_PIDS=1024` slots; exited pids are evicted first, then
  the least recently used. The symbol result hash
  is bounded at `SC_MAX_CAP=256k` entries (clears and rebuilds at the ceiling).
  The line parser is shared: `src/common/maps.{c,h}` exposes `anubee_parse_maps_line`
  and is used by all six `/proc/<pid>/maps` consumers across the codebase.
  `funcs` previously had a simpler local resolver (`lookup_caller`) that only
  produced module+offset with no symbol names; the merge gives `funcs` real function
  names, JIT/vDSO resolution, and `.gnu_debugdata` for free, while `syscalls` gains
  APK-embedded `.so` naming.
- **The argument-parsing contract is shared, not duplicated.** All six engines use
  GNU argp (auto `--help`/`--usage`/`--version`). `src/common/engine_args.h` provides
  `struct common_args`, `COMMON_ARGS_INIT`, `COMMON_ARGP_OPTIONS`, and
  `parse_common_arg()`. `syscalls` and `funcs` embed `struct common_args` and use the
  full six-flag contract (`-o -v -q -J -b -Q`). `lib`, `dump`, and `correlate` use
  argp directly but advertise only the flags they have behavior for — the dead-flag
  trap is intentionally avoided (see BACKLOG "Won't do"). `syscalls` and `funcs`
  pre-fill the package name from `rc->pkg` before calling `argp_parse`, so the
  coordinator never injects `-P` into either engine's argv section. The other engines
  take `-P` directly.
- **The device/launch layer is shared, not duplicated.** `sh_exec` (run an Android
  shell command), `resolve_uid` (app UID from its data dir), `resolve_component`
  (launchable activity), and `anubee_launch_app` (the canonical clean relaunch:
  force-stop → wait-for-stop → `am start -S -n <component>`; optionally writes
  the launched PID into a `pid_t *out_pid` out-param) live once in
  `src/common/launch.*` as `anubee_*` and are used by all five engines. They are
  linked once into `common.part.o`, exporting only the `anubee_*` API (see
  `COMMON_API` in the Makefile).
- **All five tracing engines are split into setup/run/teardown phases.**
  Each engine's `cmd_<engine>` entry is a thin wrapper over
  `<engine>_setup(argc, argv, rc)` (parse + open/load/attach + arm UID, stopping
  *before* the app launch), `<engine>_run(stop)` (the ring-buffer poll loop, exits
  when the shared `volatile sig_atomic_t *stop` is set), and
  `<engine>_teardown()`. The launch is owned by the caller (the wrapper standalone,
  or a combined runner) via `anubee_launch_app`, and `struct anubee_run_ctx`
  (`src/common/launch.h`) carries a pre-resolved UID + package name into each
  `*_setup`. Standalone behavior is unchanged; the split exists so engines can be
  armed, launched once, and polled together. The `trace` runner drives
  `syscalls` + `funcs` + `lib` + `dump` concurrently from one launch, or one
  PID-attach via top-level `-p` (Phase 3d: `trace` injects `-p <csv>` into each
  requested engine's own argv and skips the launch — each engine already arms
  `target_pids` itself from `-p`, so no `anubee_run_ctx`/`launch.h` change was
  needed). `correlate` is now wired into `trace` too (GA2 complete): unlike the
  other four, its uprobe attach needs the launched PID, only known post-launch,
  so `correlate_setup` no longer launches internally — it now honors `rc->pkg`
  pre-fill like the others and arms everything PID-independent, and a 5th public
  function, `correlate_attach(pid)`, does the post-launch uprobe attach. Both
  `cmd_correlate` (standalone) and `trace`'s coordinator call
  `anubee_launch_app(..., &pid)` themselves and then `correlate_attach(pid)` right
  after — `correlate_attach` is a no-op in `-p` attach mode, where PIDs are
  already known at setup time and attached there instead.
  The driver contract itself (`<engine>_setup`/`_run`/`_teardown` signatures) is
  now declared once in `src/common/engine_driver.h`, included by both `trace.c`
  and every engine's `.c` — a signature change is a compile error instead of the
  silent coordinator-boundary UB the two hand-maintained lists used to allow
  (AA3; see BACKLOG.md).
- **The firewall-aware capability registry is the single audit point.** `src/common/capabilities.*`
  holds the static table of every BPF object and whether it writes into the target's
  userspace memory (the detectability firewall bit). Uprobe-bearing capabilities set
  `writes_target_memory = true`: `funcs`, `correlate`, and `mod:prop-read` (libc
  uprobes); all kprobe/tracepoint capabilities (`syscalls`, `lib`, `dump`,
  `mod:proc-event`, `mod:execve`) are `false`.
  Each subcommand loads exactly one object of known, documented loudness, so there
  is no implicit composition layer for a loud object to leak through. The registry
  is the single audit point + regression guard, and it is now build-enforced: the
  `capdump` tool (`tools/capdump.c`) compiles this table to `name<TAB>0|1` rows, and
  `scripts/check-firewall.sh` (`make check-firewall`, run in CI) checks each quiet
  `.bpf.o` for uprobe/uretprobe sections and each engine object for
  `bpf_program__attach_uprobe` refs against it, so the table can no longer drift
  from the objects it describes. See §9.

### Why partial-link + symbol localization

The two engines were independent programs that each assumed they owned the global
namespace (e.g. both define `verbose`; the funcs engine exposes
bare globals like `skel`, `out_print`). Naively linking their
objects together fails with `multiple definition` errors.

The Makefile solves this without rewriting either engine: it compiles each
engine's objects, **partial-links** them into one relocatable object
(`ld -r`), then **localizes every symbol except the single `cmd_*` entry point**
with `objcopy --keep-global-symbol=cmd_<engine>`. After that, each engine's
internals are file-local and cannot collide; only `cmd_syscalls` / `cmd_funcs`
remain visible to `main()`. The only source change required was renaming each
former `main()` to its `cmd_*` name.

### Build pipeline (Makefile)

1. **libbpf** — vendored at `third_party/libbpf`, cross-built static.
2. **BPF objects + skeletons** — built with host clang (BPF is arch-neutral; CO-RE
   relocates against the device kernel at load). One skeleton per engine (five):
   - `build/syscalls.skel.h` (name `syscalls`)
   - `build/lib.skel.h` (name `anubee_lib`)
   - `build/correlate.skel.h` (name `anubee_correlate`)
   - `build/dump.skel.h` (name `anubee_dump`)
   - `build/funcs.skel.h` (name `funcs_bpf`) — `funcs.c` includes it via
     `"funcs.skel.h"` (resolved by `-I$(BUILD)`). (`funcs.bpf.c` `#include`s the
     module `.bpf.c` files, so it is a single BPF compilation unit.)
3. **syscall name table** — `build/syscalls_gen.h`, generated by preprocessing
   `<sys/syscall.h>` with the cross compiler (arm64 generic ABI).
4. **userspace objects → per-engine partial-link + localize → final static link**
   with `-lelf -lz -lzstd -llzma` (superset across all engines; lzma decodes
   `.gnu_debugdata` mini-debug-info in the symbolizer).

`vmlinux.h` (committed) is the build input shared by all BPF objects; it is
regenerated manually from kernel BTF only on a kernel change — see
[Regenerating `vmlinux.h`](#regenerating-vmlinuxh-kernel-btf). The 6 MB `vmlinux.btf`
blob is no longer committed. The container build (`misc/Dockerfile` + `scripts/build.sh`) just
runs this same Makefile inside a pinned image, so there is a single source of
build truth.

#### Regenerating `vmlinux.h` (kernel BTF)

`vmlinux.h` is generated from a kernel's BTF. Regenerate it only when targeting a
kernel whose types differ from the committed header.

**Requirement:** a kernel built with `CONFIG_DEBUG_INFO_BTF=y`, which exposes BTF at
`/sys/kernel/btf/vmlinux`, plus `bpftool`.

**Which kernels have BTF:** Android **GKI** kernels (Android 12+ / kernel 5.10+, and
5.4 GKI) ship BTF by default. Vendor, older, or heavily customized kernels frequently
do not. Check on the device:

    adb shell ls -l /sys/kernel/btf/vmlinux

**From the target device (recommended — types match the kernel ANUBEE runs on):**

    adb pull /sys/kernel/btf/vmlinux vmlinux-device.btf
    make regen-vmlinux ANUBEE_VMLINUX_BTF=vmlinux-device.btf

**From the host kernel** (most modern distros — Ubuntu 20.10+, Debian 11+, Fedora —
expose `/sys/kernel/btf/vmlinux`):

    make regen-vmlinux

**Fallback (kernel lacks embedded BTF):** encode BTF from a `vmlinux` ELF that carries
DWARF, using `pahole` (Debian/Ubuntu `dwarves` package), then point the override at it:

    pahole --btf_encode_detached vmlinux.btf vmlinux
    make regen-vmlinux ANUBEE_VMLINUX_BTF=vmlinux.btf

**CO-RE note:** prefer the device kernel's BTF. CO-RE relocations tolerate a
host/target type mismatch as long as every field the BPF code reads exists in the BTF
used, but generating from the target kernel avoids surprises.

### Testing tiers

A test pyramid mirroring the cost of each check; the cheap tiers gate the
expensive one:

1. **Host unit tests** (`tests/`, `make test`) — pure, host-compilable logic with
   no device and no cross-toolchain. `tests/test_probe_spec.c` links the real
   `src/common/probe_resolve.c` (host `cc` + `-lelf`) and asserts the custom
   probe-spec grammar (`MOD!FUNC(S,V,F,A)>V` — `A` = sockaddr, gated BPF capture +
   `decode_sockaddr` at display time, so a probe on e.g. `connect` renders
   `ip:port` instead of a raw pointer), `@offset` (a file offset, not a readelf/nm
   vaddr), lowercase types, return-only
   vs paired, arg clamp, and rejection of malformed input). Milliseconds; the first
   thing to extend when adding pure logic (escaping, decoders, maps parsing).
2. **CI** (`.github/workflows/ci.yml`) — two jobs on every PR/push: `make test`, and
   the containerized `scripts/build.sh` cross-build so the binary can't silently
   stop compiling. The device tier is deliberately *not* in CI (no physical device).
3. **Device acceptance** (`scripts/device-test.sh`, `make device-test`) — the only
   tier that exercises real attach + CO-RE relocation against the live kernel.
   Pushes the fresh binary (md5-skip when the on-device copy matches, so a flaky
   adb link doesn't stall the run) and per capability asserts it attaches and emits
   real output: `lib` → `[lib]` lines including bionic `libc.so`; `syscalls` → the
   attach banner or live `[syscall] > [CALL]`/`[RET]` events (SYM1, was `==>`/`<==`).
   Knobs: `ANUBEE_TEST_PKG`,
   `ANUBEE_TEST_TIMEOUT`. Three non-obvious device facts are baked in (and documented
   in the `testing-anubee-on-device` skill): run anubee in its **own** `su -c` (chaining
   `am force-stop; anubee` drops it into a reduced context → BPF `-EPERM`); anubee handles
   both **SIGINT and SIGTERM** via the shared 2-stage stop handler (`runtime.c`);
   `device-test.sh` sends `-s INT` to match the interactive Ctrl-C path (`-k 3` keeps
   the SIGKILL backstop); and grep the captured output with here-strings (an `echo |
   grep -q` pipe SIGPIPEs under `pipefail` on large output).
4. **Realistic app-driven verification** (`scripts/moddemoapp/`, manual, not
   part of `make device-test`) — for capabilities where a synthetic
   trigger's fidelity to the real threat model is itself in question
   (`mod massdelete-detect`/`mod exfil-detect`: does a real app's own file
   and network activity, not a purpose-built binary, actually get seen?).
   `scripts/moddemoapp/anubee-moddemoapp.apk` is a committed, prebuilt,
   signed APK (`dev.anubee.moddemoapp`) — install it directly, or rebuild
   from source via `scripts/moddemoapp/build.sh`. Unlike the old
   `massdeleteapp` (code-free, paired with an externally su-exec'd trigger
   binary), this app performs both a mass-delete burst and an exfil burst
   itself, on launch, via ordinary Android `File`/`DatagramSocket` APIs.
   Attach with `anubee mod -P dev.anubee.moddemoapp -m massdelete-detect
   -m exfil-detect -o <file>` — no companion process, one command. This is
   also how the MediaStore-trash blind spot noted in §6.6 was found: real
   file managers routing "delete" through `IS_TRASHED` never reached this
   at all.

### Attach modes: launch (`-P`) vs PID (`-p`)

Every standalone engine supports two mutually exclusive attach modes, unified via
`src/common/engine_args.h` (`struct target_args`, `TARGET_ARGP_OPTIONS`, `parse_target_arg`):

- **`-P PACKAGE`** (launch mode, default): resolves the package UID, arms `target_uids`
  (or `target_pids` if `-p` accompanies), then calls `anubee_launch_app` to force-stop and
  relaunch the app. Every event from the first thread is captured.
- **`-p PID[,PID...]`** (PID mode): arms `target_pids` (key = TGID, value = 1) for each
  listed PID. No app launch. The BPF gate is `uid_matches() || pid_matches()`, so running
  processes are traced precisely by TGID without touching UIDs. `-p` and `-P` are mutually
  exclusive; exactly one is required.
- **`--siblings`** (opt-in widen): when used with `-p`, also resolves each PID's UID and
  arms `target_uids`, so processes sharing the same app UID are included. Implemented in
  userspace (the `||` gate makes it a map-fill choice).
- **Follow-fork** (`src/common/follow_fork.bpf.h`): in PID mode an `anubee_follow_fork`
  program on `tp_btf/sched_process_fork` inserts a child's TGID into `target_pids` when its
  parent is tracked. New *threads* (child `pid != tgid`) are skipped: the tracepoint fires
  for thread creation too, and inserting thread ids used to fill the 64-slot map so later
  child processes were silently not followed. On by default; `--no-follow-fork` disables
  it. Zero cost when `target_pids` is empty (launch/UID mode).
- **Uniform no-op warnings (2026-07-18).** Four flag combinations that used to
  resolve silently now print a one-line stderr warning and the run continues
  unchanged (warn, don't error - the flag just has no effect in the chosen
  mode, nothing is actually contradictory): `--siblings`/`--no-follow-fork`
  without `-p` (`anubee_target_warn_noop`, shared via `engine_args.h`, called
  from each of `syscalls`/`funcs`/`correlate`/`lib`/`dump`'s `ARGP_KEY_END`);
  `-A`/`--activity` in `-p` attach mode (checked locally per engine -
  `syscalls`/`funcs`/`lib`/`dump`; `correlate` has no `-A`); and `--snapshot`
  without `-o` (`syscalls`/`funcs` only - no `.stacks` sidecar without an
  output file to write it beside). `trace` broadcasts
  `--siblings`/`--no-follow-fork` to its sub-engines in `-p` mode as before,
  but in `-P` launch mode it does not broadcast them and instead warns once
  at the trace level, to avoid tripling the same message.

---

## 2. The `syscalls` engine (kprobe, injectionless)

- Hooks the arm64 64-bit syscall dispatcher (`kprobe/do_el0_svc`) for entry,
  curated per-function `kretprobe/__arm64_sys_*` for return values, and
  mmap/munmap uprobes to track library load ranges. A best-effort
  `kprobe/do_el0_svc_compat` also covers 32-bit/AArch32 app code (CR2):
  entry-only, no return values, and rendered with numeric names
  (`compat_syscall_<nr>`) since the EABI syscall-number namespace has no name
  table here; attach is non-fatal (kernels without `CONFIG_COMPAT` simply don't
  get 32-bit coverage). vDSO calls issue no `svc` at all, so they're invisible
  to `syscalls` by construction, on either ABI.
- **In-kernel stack-origin filter is an "issued by" heuristic, not "present on
  the stack":** gates on the app UID (installed *before* launch, so every
  thread is traced from its first syscall), then — unless in capture-all mode —
  cheaply rejects a syscall if the target library has no range armed yet (see
  the pre-arm-window caveat below), otherwise keeps the event only if the
  trap-PC frame (`stack[0]`, frame-pointer-independent) or its immediate caller
  (`stack[1]`, one FP hop) lands inside the target library's executable range.
  Earlier versions matched *any* frame on the walked stack, which over-attributed
  transitively (e.g. `targetlib → malloc → mmap` counted as a target-lib
  syscall even though libc's `malloc` issued it, CR2) — deeper frames are no
  longer checked. The tradeoff: this depends on `stack[1]` being walkable, so a
  frame-pointer-omitted target library degrades to `stack[0]`-only attribution
  (still catches hand-asm inline-`svc` code, since that needs no frame pointer).
- **Pre-arm window.** Arming a range is asynchronous to the kernel-side mmap —
  the mapping event has to travel kernel ringbuf → drain thread → BPF map write
  before the filter can match it. A syscall the library issues in that window
  is dropped, not mis-filtered, counted by the `prearm_drops` coverage field.
  The window is minimized (armed on the drain thread, ahead of the processing
  queue) but not eliminated.
- **Compact drain queue storage.** Syscall records and stack snapshots are
  stored in the `-Q` queue in compact form (`src/syscalls/evpack.h`: only the
  valid stack, string, sockaddr and snapshot bytes), so the same queue holds
  several times more events than the fixed ring record size suggests. A final
  `[drops] N of M events dropped (P%)` line is printed last at teardown whenever
  ring or queue drops occurred; the `[coverage]` record and its JSON are unchanged.
- Output: structured per-event JSONL (see §7) **and** stdout simultaneously —
  `-o` no longer implies `-q` (SYM1 dual-channel-always); `-q` is the sole,
  independent stdout silencer. Live events print via the shared
  `common/human_out.c` grammar (`ts_print`/`human_detail`: timestamp prefix,
  own `[syscall]` tag, indented `args[N]`/backtrace continuation lines). The
  same mmap/munmap probes that feed the stack-origin filter also emit
  `{"type":"lib",...}` / `{"type":"unlib",...}` records for every executable
  load/unload **to the `-o` sink** (via the shared `anubee_libtrace_emit_lib/unlib`);
  the `-v` `map`/`unmap` trace lines are the stdout echo, now on the same
  timestamped grammar (`[syscall] > [MAP] ...`). At teardown, a
  `syscalls_summary` record (per-syscall-name call counts) prints to stdout
  and, if `-o` is active, to the sink — see §7.
- **`--snapshot` captures a frozen user-stack window.** Available in both library-filter
  and capture-all mode (W6-A, 2026-06-29); in capture-all mode with no `-s`/`-x` syscall
  filter a one-line firehose warning is printed (a 32 KB snapshot per distinct stack across
  all syscalls). `--snapshot` given without `-o` is itself a no-op (Fix D): a stderr warning
  prints and snapshots stay disabled, since there is no output file to write the `.stacks`
  sidecar beside. The BPF program captures up to
  `ANUBEE_SNAP_MAX` bytes from `sp` upward in **`ANUBEE_SNAP_CHUNK` (4 KB) page-sized chunks**,
  stopping at the first faulting (unmapped) chunk so the full contiguous stack prefix from
  `sp` is kept instead of an all-or-nothing read (W3-window, 2026-06-29). Also captures the
  **full GP register file** (x0..x30, `regs[31]`), pc/sp/fp/lr (legacy mirror), and a
  `truncated` flag — **redefined**: `1` means `snap_len == ANUBEE_SNAP_MAX` (the window filled
  without faulting, so the stack may extend beyond what was captured = genuinely incomplete);
  `0` means a chunk faulted, i.e. capture reached `stack_base` = all mapped stack captured =
  complete. `snap_len` is now any multiple of 4 KB (on-device: a 4096→32768 spread), not the
  old bimodal 8192/32768. These are emitted as a sidecar `{"type":"stack",...}` record
  (see §7). The register file is the CFI initial state for the DWARF-based software
  unwinder (`src/common/dwarf.c` + `cfi_unwind.c`; see [BACKLOG W1](BACKLOG.md)).
  The snapshot struct and BPF helpers live in `src/common/stack_snapshot.{h,bpf.h}` and
  are shared with the `funcs` engine.
- Supports both attach modes (see [Attach modes](#attach-modes-launch--p-vs-pid--p)): `-P PACKAGE` (fresh launch) or `-p PID[,PID...]` (attach to running; skips launch). `--siblings` widens to same-UID in `-p` mode; `--no-follow-fork` disables child-following.

### §2.1 CFI-unwind layer (`cfi_unwind_snapshot`)

Immediately after writing the raw `{"type":"stack"}` sidecar record, `json_emit_stack`
calls `emit_cfi_backtrace`, which CFI-unwinds the frozen snapshot and emits a companion
`{"type":"cfi_stack"}` record to the same sidecar file. The two records are correlated
by `stack_id`.

```mermaid
flowchart LR
    snap["struct anubee_stack_snapshot\n(regs + snap[] window)"]
    unwind["cfi_unwind_snapshot(pid, snap)\nsrc/common/symbolize.c"]
    step["cfi_step(sec, module_pc, regs, &sp, &pc,\n  snap->snap, snap->sp, snap->snap_len)\ncfi_unwind.c — reads only the frozen window"]
    sym["sym_resolve(pid, pc, sym)\nsymbolize.c"]
    emit["emit_cfi_backtrace\nsyscalls.c"]
    out["{#quot;type#quot;:#quot;cfi_stack#quot;,\n#quot;cfi_backtrace#quot;:[{frame,addr,symbol,kind},...]}"]

    snap --> unwind
    unwind --> step
    step -->|"caller pc"| unwind
    unwind -->|"out_pcs[]"| emit
    emit --> sym
    sym --> out
```

**Algorithm (`cfi_unwind_snapshot`):**
1. `unwind_regs_from_snapshot(snap, &r)` — seed `regs[0..30]`, `sp`, `pc` from the frozen register file.
2. Per iteration (cap 256): record `pc` → `out_pcs[n++]`; look up the mapping via `pm_get` + `find_mapping_refresh` (with a one-shot forced
`/proc/<pid>/maps` re-read on a miss — a capture-all snapshot is often symbolized while the
pid's cached maps still predate the libraries the stack runs through); compute `load_base` via `module_base`; call `cfi_get(path, elf_off, load_base, ...)` to get the cached `cfi_section`; call `cfi_step` with the **frozen `snap->snap` window** (bounds-checked, never live target memory); stop when `cfi_step` returns 0 (no FDE, RA undefined, pc==0, or OOB stack).
3. The `cfi_get` pointer is **consumed by `cfi_step` in the same iteration** before the next call — it points into a realloc'able cache and must not be held across iterations.

**Frame classification (`kind` field):**
- `"native"` — default; a C/C++ frame in any native `.so`.
- `"jni-trampoline"` — symbol contains `art_jni_trampoline`; the ART bridge from native into managed code.
- `"managed"` — symbol comes from a `.oat`, `.odex`, or `.vdex` file (ahead-of-time compiled Java).
- `"interp"` — symbol is an ART interpreter entrypoint (see `is_interp_frame`); the managed method lives in a ShadowFrame and cannot be named by CFI alone. The snapshot-scan locator (`nterp_name`) corroborates an `ArtMethod*` candidate against a live dex_pc in the frame window (via `dex_lookup_range`), rejects stale spills, and names the method with a `+0x<dexpc>` bytecode-offset suffix on corroborated hits; uncorroborated frames fall back to a bare best-effort name.

**Firewall:** `cfi_step` reads stack bytes exclusively from the `snap->snap[]` window captured in-kernel at trap time. It never calls `proc_mem_read` or touches live target memory. No uprobe is added. The firewall is clean.

**Native-frame unwinding (RA default).** The CFI return-address register defaults to
*same-value* — until a function spills its link register the return address is still live in
x30. Leaf frames (every libc syscall stub such as `__openat`, and the `art_jni_trampoline`
stub itself) emit no RA rule, so without this default they read as top-of-stack and the
unwind stops at frame 0. With it, native unwinding walks the full chain (verified on-device:
1 → 18 frames). Any explicit CIE/FDE rule overrides the default.

**PAC-signed return addresses (`DW_CFA_AARCH64_negate_ra_state`).** PAC-built AArch64
libs — the ART apex set (`libart`, `libjavacore`, `libnativeloader`, `libartbase`,
`libdexfile`) — emit `DW_CFA_AARCH64_negate_ra_state` (opcode `0x2d`) to toggle the
`ra_signed` column in the CFI row state; `remember`/`restore` correctly preserves
`ra_signed` across nested CIE state. `cfi_step` calls `anubee_pac_strip` to mask PAC bits
from the recovered RA before use. Without this, these libs produced a terminal
`CFI_RUN_FAIL` (dominant failure on a real RASP-protected target app: 167/201 stacks, 83%).
Fixed in commits `c905f78`, `e2e026a`, `655314f`.

**Raw vs CFI backtrace.** The syscall event's own `backtrace` is the cheap kernel
frame-pointer walk (`bpf_get_stack`). The FP chain cannot cross `art_jni_trampoline` — the
managed caller above it keeps no AAPCS `[fp,lr]` frame — so that backtrace **stops at the
trampoline**, tagging the frame `"fp_unwind_end":"jni-trampoline (managed caller in
cfi_stack)"` rather than emitting a misread ART quick-frame value (a garbage
`[unmapped]`/non-canonical address). The companion `cfi_stack` record is the path that
actually crosses the trampoline. Interpreter bridges are left intact (the interpreter is
native C++ and keeps a valid FP chain through it). The same frame-pointer dependency
applies to the in-kernel attribution filter (§2): a target library built
`-fomit-frame-pointer` or with hand-written asm can make `stack[1]` unwalkable
garbage — precisely the RASP/anti-tamper `.so` case this tool is meant for.
Attribution then falls back to `stack[0]` (the trap PC itself, which needs no
frame pointer) rather than reporting a false miss.

**Forked-child attribution.** Every frame is resolved against the event's own pid,
in the maps model of that pid as it was at the event (see "Event-sourced maps"
below). A child that is already gone when it is first seen, or that has exec'd
since the event, starts as a copy of its parent's model at that point in the
stream, so an `execve` stack that predates the exec still names the parent's
libraries. The parent tgid is recorded only for a process's main thread (where
thread id equals thread group id), for `execve`, and on every library map event;
userspace remembers it per process, so later events from other threads find it
too. This is best effort: a child whose parent was never seen keeps its own
`/proc` seed, or stays unresolved when it has none.

**Event-sourced maps.** The `syscalls` and `funcs` workers number every record they
pop. A syscall keeps the number of its entry record until it is named at return.
Library map events add lines to the pid's model and unmap events retire them with
that number instead of deleting them, so the unmap burst of an exiting or exec'ing
process does not change the frames of events recorded before it. A lookup miss on
a live pid merges a fresh `/proc/<pid>/maps` read into the model (it adds lines,
never retires them), and ring drops mark the models for such a reread. A map event
carries only the executable segment of a library, so its load base comes from the
ELF program headers when the first segment is not in the model. Each mapped file
is also held open once per (dev, inode) when its map event arrives, so memfd-backed
and deleted libraries keep their symbols after the process exits.

**Current status & remaining walls.** Native unwinding works on-device and the real
`boot.oat` trampoline FDE is verified to recover the managed caller. All major blockers
to a live jni-trampoline→managed cross are resolved: **W6** (capture-all snapshots, done
2026-06-29), maps-cache staleness (`find_mapping_refresh`), **W3-window** (chunked capture,
done 2026-06-29), **CFI-misstep** (module_base gapped walk-back, done 2026-06-30 — commits
`73a9ceb`, `e8fd9e2`), and **PAC `negate_ra_state`** (done 2026-06-30 — commits `c905f78`,
`e2e026a`, `655314f`, `63f1570`). On a real RASP-protected target app:
`CFI_RUN_FAIL` **167/201 → 0**; `art_jni_trampoline` crossings **59 → 131**;
reached-managed-frame **21 → 74**.

The **nterp interpreter-frame naming wall is resolved**: the snapshot-scan
locator (`nterp_name`, `src/common/art_nterp.c`) corroborates each `ArtMethod*` candidate
against a live dex_pc in the frame window (via `dex_lookup_range`), rejecting stale spills,
and emits the method name with a `+0x<dexpc>` bytecode-offset suffix on corroborated hits.
The **full interpreted call chain** is named (2026-07-02) by `nterp_chain`: from the nterp
terminal it keeps scanning the frozen snapshot upward, emitting *every* dex_pc-corroborated
frame (innermost-first) as consecutive `"kind":"interp"` cfi_stack frames — not just the
terminal (`nterp_name` remains the single-frame fallback when the chain is empty, so naming
never regresses). Precision-over-recall: uncorroborated candidates are dropped.
**TBI fix (2026-07-02):** `art_method_chase` now strips the Android top-byte tag from the
native `DexCache.dex_file_` / `DexFile.begin_` pointers before deref — without this the
chase aborts (`/proc/mem` rejects tagged addresses) and nterp naming silently resolves
nothing on tagged-DexFile targets. Device-verified on a real target: the interpreted chain
reaches 13+ frames deep. See BACKLOG Resolved/Done for full detail. **W5** (JIT `[anon]` code-cache mini-ELF CFI) is technically
reachable but ≈0 payoff on measured workloads (9/201 stacks); not the immediate priority.

**Diagnostic flag (`ANUBEE_CFI_DEBUG=1`).** When set, `emit_cfi_backtrace` enriches each
`cfi_stack` frame with per-step CFI internals (`module_pc`, `load_base`, `elf_off`, `fde_found`,
`fde_pc_lo/hi`, `cfa`, `ra_slot`, `ra_value`, and a `stop_reason` — `CFI_OK`/`NO_FDE`/
`RA_READFAULT`/…/`SNAP_NO_MAPPING`/`SNAP_CFI_GET_NULL`). Off by default → the sidecar schema is
byte-identical; reads only the frozen snapshot (firewall unaffected). It is the tool that
located the module-base bug and stays available for future CFI diagnosis.

**Limits:**
- **Managed (Java) naming is experimental / best-effort**, not a guaranteed capability —
  the largest and most version-fragile surface in the tool, for a feature outside its
  core stealthy-syscall focus. A silent BuildID miss (untracked ART build or vendor
  rebuild) disables it entirely for that run with no per-record marker: treat an absent
  `java_stack`/managed frame as "not verified this run," never as "app used no Java."
  See the CFI/managed-frame-naming and CR4 items in BACKLOG for the full caveat.
- Works only for **compiled-JNI** paths where the Java method was compiled to native (`.oat`/`.odex`/`.vdex`) and its frame appears in the CFI-unwound chain.
- Interpreter frames are detected by `is_interp_frame` and tagged `"kind":"interp"`. `nterp_chain` names the full interpreted chain from the terminal (each frame dex_pc-corroborated via `dex_lookup_range`, `+0x<dexpc>` suffix, innermost-first); uncorroborated frames are dropped (precision over recall). `nterp_name` is the single-frame fallback. Recall is bounded by the snapshot window (a chain deeper than the captured window truncates), and adjacent frames of the *same* `ArtMethod*` are deduped — so a directly-recursive `A→A` collapses to one entry (`A→B→A` is unaffected). The switch-interpreter `Thread→ManagedStack→ShadowFrame` walk (`art_shadow.c`, shipped and wired into both the compact `managed[]` chain and the full `cfi_stack` JSON) is the authoritative alternative at its own (`ExecuteSwitchImpl`) terminal — it reads a different `ManagedStack` field than nterp and cannot substitute for it at nterp's terminal; nterp's stack-slot guess-path stays primary there (tracked as CR4 "Path Y" in BACKLOG).
- **Onboarding a new ART build (managed-frame naming).** The version-coupled offsets are
  keyed on the target's `libart.so` BuildID: `art_buildid_offsets` (`src/common/art_buildid.c`)
  reads the target BuildID and returns the matching `k_table` row (both the ShadowFrame and
  nterp offset families in one `struct art_offsets`); an unrecognized build is a clean
  default-off no-op. To add a device/ART build without recompiling per iteration, set
  `ANUBEE_ART_OFFSETS=<file>` to a `key=value` row (`buildid=` + the 13 offsets, `#` comments and
  whitespace tolerated); it overrides `k_table` **only when its BuildID matches** the running
  libart (else it is ignored and `k_table` is used — fail-closed). Workflow: pin the offsets
  from AOSP `platform/art` + `platform/bionic` at the matching release → write the row →
  run anubee with `ANUBEE_ART_OFFSETS` **and** the `scripts/nterp-oracle/` Frida/ART oracle →
  iterate the offsets until the oracle confirms the names → bake the confirmed row into
  `k_table`. Reads-only (own-process file); no target write.
  - **Known builds / source-bound offsets.** `k_table` carries two rows for the same
    POCO C85 (Android 15) device: `1f156fc6...` and `cecb684d...`, the latter an OTA libart
    rebuild (same Android 15, new binary, new BuildID). Their 13 offsets are **identical**,
    empirical evidence the offset layout is bound to the AOSP source release
    (`android15-release`), not the compiled binary. So an OTA that only rebuilds libart within
    the same release needs a fresh row keyed on the new BuildID but **reuses** the offsets; a
    genuine ART version bump is what shifts them. The `cecb684d...` row was Frida-oracle-verified
    on 2026-07-08 (95.6% of emitted interp names were real app methods the ART-native oracle
    also observed).
- Inlining defeats CFI attribution: an inlined callee has no FDE and cannot be named.
- Cross-thread offloaded syscalls are not attributed (CFI is per-tid).
- All capture behavior is flag-driven via GNU argp
  (`-P`/`-p`/`-l`/`-A`/`-s`/`-x`/`-e`/`-F`/`-q`/`-v`/`-J`/`-o`/`-b`/`-Q`/`--snapshot`/
  `--siblings`/`--no-follow-fork`); option ordering does not matter; `--help` is
  auto-generated; `--version` prints `anubee syscalls`. The library selector `-l <selector>`
  is repeatable and OR'd (each `-l` adds to the match set, not last-wins); with
  **no `-l` given at all, capture-all is the default** - there is no separate
  "capture all" flag; `-a` was removed (2026-07-18) since it was redundant with
  the no-filter default (`-s`/`-x` still narrow the
  syscall set). `-s`/`-x`
  (syscall allow/deny lists) are also repeatable and accumulate (comma-joined); an `-s`
  allowlist that resolves to zero valid syscalls is now a hard error, not a silent no-op.
  `-e SPEC`/`-F FILE` load probe specs: `syscall:[!]NAME`, `lib:[!]PATTERN`, and
  `syscall:LIBPATTERN!NAME` to scope one syscall to one library (see `docs/probe-specs.md`
  for the full grammar, restrictions, and worked examples). An unprefixed `-e` value on
  `syscalls` defaults to `syscall:` kind, unlike every other engine's universal `funcs:`
  default, with a stderr warning naming which `-e` values used the default; `-F` files
  keep the universal `funcs:` default regardless of engine. A malformed line in a `-F`
  file aborts loading the whole file rather than being silently skipped
  (`src/common/probe_spec_loader.c`).
  The sole runtime env var is `ANUBEE_DEBUG=1`, which surfaces libbpf's verbose
  load/relocation logging (otherwise suppressed) — the first thing to check on a BPF
  load `-EPERM` or CO-RE/relocation error.

## 3. The `funcs` engine (uprobe, spec-driven)

- Attaches uprobes/uretprobes to functions selected by **probe specs**
  (`specs/*.spec`, format `[KIND:]TARGET[(ARGTYPES)][>RETTYPE]` — `funcs:`/omitted
  (default) is `MODULE!FUNC[@OFFSET]`, each side exact/glob(`*?[`)/`/regex/`;
  `syscall:`/`lib:`/`mod:` select targets for the other engines from the same file)
  or by module+function regex. Captures typed arguments (string/value/fd), return
  values, call→return timing, and a call stack. The old `-I`/`-i`/`-r` regex flags
  have been removed; `-e SPEC`/`-F FILE` now bulk-match both the module and
  function sides via `/regex/`-delimited targets (e.g. `-e 'libc.so!/^encrypt/'`
  attaches to every matching symbol; a bare `>RETTYPE` suffix with no `()` makes
  it return-only, matching the old `-r`'s semantics; `()` plus `>RETTYPE` makes it
  a paired call+return probe).
- **Configurable ring buffer size** (`-b/--bufsize MB`): sets the BPF ring buffer
  (`events_rb`) to `MB` MiB (rounded up to the next power of two). Default: 4 MiB.
  The ring holds raw kernel events before userspace drains them; a larger ring
  absorbs bursts without dropping events at the BPF side.
- **Decoupled drain:** MAP/UNMAP/module events are handled inline on the poll
  thread (they attach uprobes and must race the just-mmap'd library). CALL and
  RETURN events are pushed into a configurable `struct anubee_evq` userspace queue
  (default 256 MiB, `-Q MB`) and
  processed on a dedicated worker thread, so the kernel ring stays drained
  regardless of symbolization/JSON latency. Synchronized with three mutexes:
  `g_targets_lock` guards `probe_targets[]` between the MAP attach path and the
  worker's `find_target_by_entry_addr` lookup; `g_out_lock` serializes stdout/stderr
  lines between the two threads; `g_sink_lock` serializes `g_sink` writes between
  the drain thread (lib/unlib records) and the worker thread (call/return records).
- Output: human-readable text to stdout unless `-q` is given (`-q` suppresses console
  output). When `-o FILE` is passed, structured records for CALL and RETURN events are
  written via the shared `anubee_sink` (see §3.1 and §7) **in addition to** console
  output — `-o` and stdout are independent channels (SYM1 dual-channel-always,
  consistent with all other engines); pass `-q` alongside `-o` for file-only output.
  Output is always JSONL (one record per line, no enclosing `[...]`) — SYM1
  Phase 5a made this the uniform default across every engine; `-J`/`--jsonl`
  is accepted but a no-op. At teardown, a `funcs_summary` record (per-symbol
  call counts, keyed by `module!func`) prints to stdout and, if `-o` is
  active, to the sink — see §7.
- **Attach modes:** `-P PACKAGE` launches fresh under UID-filter; `-p PID[,PID...]` attaches
  to a running process (precise, TGID-gated, follow-fork on by default). `--siblings` widens
  to the target's UID; `--no-follow-fork` disables child-following. See [Attach modes](#attach-modes-launch--p-vs-pid--p).
- **Quiet mode** (`-q`): suppresses all per-event console output in
  `process_call_return` (the `ts_print`/`out_print` CALL/RETURN/stack blocks).
- **Stack snapshot** (`--snapshot`, requires `-o`): mirrors the `syscalls` `--snapshot`
  feature. At each CALL entry the BPF program captures the full GP register file
  (x0..x30) and a frozen stack window (up to `ANUBEE_SNAP_MAX` bytes), deduped by an
  FNV-1a hash of `call_stack[]`. Deduplicated `{"type":"stack",...}` records are written
  to `<output>.stacks` (a sidecar JSONL file, identical schema to `syscalls` — see §7).
  Each CALL record in the main `.jsonl` carries `"stack_id"` linking it to the sidecar.
  The sidecar is written by the drain thread only (no lock needed).

### 3.1 Structured JSONL output (`-o`)

`-o FILE` opens a shared `anubee_sink` (8 MB buffered, JSONL) and emits one
structured record per CALL or RETURN event. Human-readable stdout text is
unchanged; no legacy `{ts,stream,tag,message}` wrapper is written to the file.
Output is always JSONL; `-J`/`--jsonl` is accepted for backward compatibility
but is a no-op.

Record shapes (from `src/funcs/funcs_emit.c`, built on the shared `emit.h` +
`trace_schema.h`):

```json
{"type":"call",   "id":42,"pid":N,"tid":N,"ppid":N,"module":"libc.so","symbol":"open",
                  "entry_addr":"0xABCDEF","offset":"0x1234","args":["0x1","0x2","0x0","0x0","0x0","0x0","0x0","0x0"],
                  "backtrace":[{"frame":0,"addr":"0x...","symbol":"libc.so\`caller+0x10"},{"frame":1,"addr":"0x..."}]}

{"type":"return", "id":42,"pid":N,"tid":N,"module":"libc.so","symbol":"open","offset":"0x1234",
                  "retval":7,"elapsed_ns":4096,
                  "backtrace":[{"frame":0,"addr":"0x...","symbol":"libc.so\`caller+0x10"}]}
```

`id` is a monotonic per-call span id (parity with the `syscalls` engine's `id`): a
CALL and its matching RETURN carry the **same** `id`, so the two records pair up
and the stream is ordered by call entry. It is the funcs frame's `span_id`
(`span_stack.bpf.h`), surfaced from the per-tid span stack — so it is
recursion-correct where the old single-slot entry map was not. `id` is `0` on the
rare CALL that hit the `MAX_SPAN_DEPTH` (32) nesting cap at entry: that call is
untracked, its RETURN isn't paired, and `0` is the honest "unpaired" sentinel
(the `syscalls` `id` is always ≥ 1; funcs reuses `0` for this one degraded case).

`backtrace` is present on both CALL and RETURN records (as long as `bpf_get_stack`
returned frames), built from `e->call_stack`/`e->stack_depth` — orthogonal to
`--snapshot`. Per-frame `symbol` is resolved by the caller (`funcs.c`, via
`sym_resolve` — the same resolver the console already uses) and passed into
`funcs_emit_call`/`funcs_emit_return` as a parallel array; `funcs_emit.c` itself
stays pure and host-testable without the symbolizer (a `NULL`/omitted symbol
just drops the `"symbol"` key for that frame — see `tests/test_funcs_emit.c`).
`ppid` and `offset` (module-relative, decimal) mirror the fields the console
already prints (`PPID:%d ... @ 0x%lx`); `offset` is omitted when the target
couldn't be resolved.

The `module` field is the library basename (no path). `args` always has `NUM_ARGS`
(8) elements in hex. `elapsed_ns` is 0 if the uretprobe was not attached. These
records share the same `type` discriminator as `anubee syscalls` / `anubee lib` output
(see §7), making them directly compatible with downstream anubee-mcp ingest.

**Implementation notes:**
- Builders live in `src/funcs/funcs_emit.c` (pure file, no libbpf/skeleton deps)
  so the host unit test (`tests/test_funcs_emit.c`) can link them without
  cross-toolchain.
- Builders are declared in `src/funcs/funcs-priv.h` and called from
  `process_call_return` in `src/funcs/funcs.c`, which runs on the worker
  thread. Emit builds directly into `g_sink.jb` then calls `anubee_sink_emit`.
  `g_sink` is multi-writer: the drain thread emits lib/unlib records and the worker
  thread emits call/return records; all writes are serialized by `g_sink_lock`.
  MAP/UNLIB records (library load/unload) are **done** — emitted as
  `{"type":"lib",...}` / `{"type":"unlib",...}` via `anubee_libtrace_emit_lib/unlib`.
  SPAWN/PROC_EXIT/EXECVE/PROP structured records are a follow-on.

## 4. The `lib` engine (kprobe, library-load only)

- Launches the target package fresh under a UID filter installed *before* launch
  via `anubee_launch_app` (force-stop → wait-for-stop → `am start -S`), so every
  executable, file-backed mapping is seen from the process's first thread, including
  forked app processes.
- The thinnest engine: it adds only a ring buffer, the target-UID map, and
  `uid_matches()`; the mmap/munmap capture, `/proc/<pid>/maps` full-path resolution,
  and the emitter are the shared `src/common/lib_trace` module (§1). No syscall hook
  and no uprobes — nothing is written into the target, so it sits on the stealthy
  side of the detectability firewall (§9).
- **CLI:** `anubee lib {-P PACKAGE | PACKAGE | -p PID[,PID...]} [-A ACTIVITY] [-o FILE] [-v] [-q] [--siblings] [--no-follow-fork]`.
  `-p` attaches to a running process (skips launch); `-P` or a positional PACKAGE launches fresh.
  Package and activity can also be given as positional arguments (back-compat). `--help`, `--usage`,
  and `--version` (`anubee lib`) are auto-generated by argp. See [Attach modes](#attach-modes-launch--p-vs-pid--p).
- Output: the unified, timestamp-prefixed `HH:MM:SS [lib] pid <N> <fullpath>
  [start,end) off=.. inode=.. ppid=..` line (via the shared `anubee_libtrace_emit_lib`,
  `common/lib_trace.c` — also used by `funcs`/`correlate` for their own `[lib]`/
  `[unlib]` lines, SYM1 Phase 4b), plus structured JSONL via `-o`
  (`{"type":"lib",...}` / `{"type":"unlib",...}`; see §7) **simultaneously** —
  `-o` no longer implies `-q` (SYM1 dual-channel-always). `[unlib]` unmap lines
  are suppressed on stdout unless `-v` is passed; the JSONL (`-o`) always
  records both. Unlike `syscalls`/`funcs`/`correlate`/`mod`, `lib` has no
  drop map or snapshot path to report on — its `[coverage]` line is an
  explicit `{"exempt":true,"reason":"..."}` record (SYM1 Phase 5b, §7),
  not silence.
- **Packed-in-APK natives (MT3).** An `extractNativeLibs=false` app maps its
  `.so`s straight out of `base.apk` instead of standalone files. On the first
  mmap event whose backing path ends `.apk`, `apk_list_sos` (`common/sym_apk.c`)
  parses the ZIP central directory and `anubee_libtrace_emit_packed`
  (`common/lib_trace.c`) surfaces every packed native inside up front (not just
  the one segment that particular event covers): a `[lib-packed] <apk> ->
  <soname> @0x<offset> (<size> b)` console line and a
  `{"type":"lib_packed","apk":..,"soname":..,"offset":..,"size":..}` JSONL
  record per entry (deduped per-APK via `mark_apk_seen`). `offset`/`size` are
  the ZIP central directory's byte-accurate `data_start`/`size` for that inner
  `.so`. The mmap event itself still gets its normal `[lib]` record, with
  `soname` resolved to the inner `.so` name when the mapped file offset falls
  inside a known entry's range (`apk_so_at_pgoff`). The syscall, funcs and
  correlate engines resolve the same `soname` on their own `lib` records, but
  only `anubee lib` emits `lib_packed`.

## 5. The `dump` engine (kprobe, live-memory dump)

- **Stealthy fresh launch**, same approach as `anubee lib`: installs a UID filter
  *before* launch, then calls `anubee_launch_app` (force-stop → wait-for-stop →
  `am start -S`), using the shared `src/common/lib_trace` probe (mmap/munmap capture +
  `/proc/<pid>/maps` resolver) to track every library mapping. No uprobes — nothing
  written into the target.
- **CLI:** `anubee dump {-P PACKAGE | PACKAGE | -p PID[,PID...]} PATTERN [-l PATTERN] [--base ADDR] [-F FILE] [-A ACTIVITY] [-d DIR] [-o FILE] [--on-map] [--now] [--check] [--raw] [-q] [--siblings] [--no-follow-fork]`.
  `-l PATTERN` is repeatable (cap 64) and OR'd with the legacy positional `PATTERN`.
  `-F FILE` loads probe specs from a file; every `lib:` line in it supplies a PATTERN
  when none is given via `-l`/positionally, not just the first (`dump_name_matches_any`
  matches against the full pattern set, not a single pattern). Two coverage warnings:
  a non-`lib:` spec line in a `-F` file is reported ("ignoring N spec(s) not applicable
  to this engine") before the run starts, and any pattern that never matched a module
  is reported ("N pattern(s) never matched any module this run") after.
  `-p` attaches to a running process (skips launch); `-P` or a positional PACKAGE launches fresh.
  Package and activity also accept positional arguments (back-compat). `--help`, `--usage`, and
  `--version` (`anubee dump`) are auto-generated by argp. See [Attach modes](#attach-modes-launch--p-vs-pid--p).
- **Machine-readable manifest** (`-o FILE`, SYM1 Phase 3 — `dump` previously had
  no `-o`/JSON output of any kind). Hand-rolled, not `COMMON_ARGP_OPTIONS`
  (`dump` already owns `-q`/`-d`, and has no `-v`/`-b`/`-Q` concept); always
  JSONL, no `-J`. One `{"type":"dump","module":..,"path":..,"base":"0x..",
  "pid":..,"raw":bool}` record per module actually written (`dump_emit.c`,
  emitted right after `write_file()` succeeds in `rebuild.c`), printed to
  console **and** the sink simultaneously — same dual-channel-always rule as
  every other engine. This is also what made `anubee trace -o <prefix>
  --dump ...`'s `<prefix>.dump.jsonl` real; before Phase 3 that injected flag
  was dead code (`dump` had no `-o` to receive it). Historical note: `dump`
  (along with `correlate`) was later removed from `trace` entirely (§6.5) —
  this fix's `-o`/manifest work stands on its own for standalone `anubee dump`.
  `dump` has no drop map
  or run-long coverage surface either (single-shot read) — its `[coverage]`
  line is an explicit `{"exempt":true,"reason":"..."}` record (Phase 5b, §7).
- **Two dump triggers:**
  - Default (on-exit): after the app terminates, rescans `/proc/<pid>/maps` for all
    mappings that match the user-supplied glob and dumps each one.
  - `--on-map`: dumps a library the instant it maps, using `(pid, start)` dedup to
    avoid re-dumping the same mapping. Useful for randomized-name or early-unmap
    libraries.
- **`--now` (requires `-p`): pure `/proc` snapshot, no BPF at all.** Both prior
  triggers only ever learn *which* pids to rescan from a library-map event
  observed through the ring buffer (`note_pid`, `dump.c:135`): the default
  trigger records a pid the first time it maps anything, and rescans it at
  Ctrl-C. Attaching `-p` to a process whose libraries are already mapped
  generates no such event, so `g_pids_n` stays 0, dump-on-exit prints
  `[dump] no app process mapped anything` and writes zero modules - and, since
  the default trigger otherwise waits for Ctrl-C indefinitely, a caller that
  never sends one (e.g. a desktop client's supervised run) hangs until
  something else kills the process. `dump_pid_modules` was always a pure
  `/proc/<pid>/maps` + `/proc/<pid>/mem` read that never needed BPF to do its
  job - the ring buffer existed only for pid *discovery*, and `-p` already
  supplies the pids directly. So `--now` (`dump_setup`, `src/dump/dump.c`)
  skips the BPF skeleton, the attach, and the ring buffer entirely: it rescans
  the `-p` targets' current maps right away and exits 0 instead of waiting for
  a signal. It is also strictly stealthier than either other trigger - nothing
  is attached to the target process at all. Mutually exclusive with
  `--on-map`, and rejected together with `-P` (`dump_args_check`,
  `src/dump/dump_args.c`): `-P` launches an app fresh, and there is nothing
  mapped yet to snapshot.
- **`--base ADDR` (repeatable, cap 64): select a module by exact load base
  instead of by name.** A `-l` pattern matches the library's mapped *path*; a
  packer or RASP that randomizes a library's on-disk name per run defeats that
  by construction. `--base` instead selects whichever module is actually
  mapped at an address the caller already observed (e.g. from a prior `anubee
  lib` run), so a renamed-per-run library cannot hide from it. `-l` and
  `--base` OR together in the same invocation (`dump_sel_matches`,
  `src/dump/rebuild.c`). `dump_parse_base` (`src/dump/dump_args.c`) rejects a
  value that does not start with a digit before calling `strtoull`, because
  `strtoull` silently wraps a leading `-` (e.g. `-1`) to `ULLONG_MAX` rather
  than failing - accepting that would quietly select every executable page in
  the address space.
- **`--check` (requires `--now`): compare live memory against the on-disk
  baseline instead of dumping.** Emits one `{"type":"modcmp",...}` record per
  selected module (`dump_check_pid_modules` / `dump_check_cb`,
  `src/dump/rebuild.c`) and writes no `.so` files. Named `--check`, not
  `--verify`, because the engines are converging on `COMMON_ARGP_OPTIONS`,
  which gives every engine a `-v`/verbose meaning that would collide with a
  `--verify` mnemonic. Only `PT_LOAD` segments with the `PF_X` flag are
  digested (`hash_exec_segments`, `src/dump/rebuild.c`): `.data`, `.got`, and
  `.data.rel.ro` are rewritten by the dynamic linker on every load (relocation
  fixups, GOT population), so hashing them would report a difference for
  every library on the device and the signal would be worthless. The verdict
  is one of five states:
  - `match` - the live executable bytes hash identically to the backing file.
  - `differ` - they do not (the unpacking / self-modification signal).
  - `nofile` - the module has no disk backing to compare against (a deleted
    file, or an anonymous mapping).
  - `apk` - the module is backed by an APK member, but no stored member
    starts at the observed file offset (a compressed member, or an
    unparseable APK). This state means only "the baseline did not resolve" -
    **not** "this module came from an APK" (see the APK resolution bullet
    below).
  - `unreadable` - a short or failed `/proc/<pid>/mem` read, a bad ELF64
    header, an unusable program-header table, or a failed allocation. This
    state exists so that none of those failure modes can ever be reported as
    `differ`: a partial read hashes wrong, and a false "modified" verdict on a
    genuinely clean library would destroy the feature's only value - a
    security signal that gets reported as compromised has to be trustworthy,
    or it is worse than no signal at all. `dump_check_image` (`src/dump/rebuild.c`)
    returns `unreadable` before ever computing a comparison whenever either
    side cannot be honestly digested.
  `--check` with `-P` (or without `--now`) is a usage error: the command prints
  the reason, exits 1 and writes nothing. This holds for every usage error in
  every engine, since parsers fail `argp_parse` via `ANUBEE_ARGP_FAIL`.
- **APK-embedded libraries are supported baselines, not `apk`-state
  fallbacks.** `extractNativeLibs=false` is the modern AGP default: the app's
  `.so` files are stored uncompressed inside `base.apk` and mapped straight
  out of it, never landing on disk as standalone files. `--check` resolves
  the correct baseline by reading the APK's ZIP central directory
  (`apk_list_sos`, shared with `anubee lib`'s packed-library enumeration) and
  matching the module's mapped file offset against a stored member's exact
  `data_start` (`dump_read_apk_member`, `src/dump/rebuild.c`). The `apk` state
  above is reported only when that lookup fails, not merely because the
  backing file is an APK.
- **`-l` can select an APK-embedded library.** The walker
  (`dump_walk_pid_modules` plus `dump_sel_matches_member`) matches the `-l`
  patterns against the stored member containing the segment's file offset
  (`apk_so_at`, a range match), so `-l libfoo.so` works for an
  `extractNativeLibs=false` app. `--base` remains an exact selector by load
  address, and the emitted `modcmp` record's `"module"` field and the dumped
  file names still say `base.apk`.
- **`DT_TEXTREL` libraries and JIT regions legitimately report `differ`.** A
  library with text relocations is rewritten in its own executable segments
  by the dynamic linker at load time (an increasingly rare case on modern
  Android, but not disallowed); a JIT-generated region is, by definition,
  written after the fact. Both report `differ` even when nothing hostile
  happened - `--check` names an observation (the executable bytes changed),
  not an inference about intent, and there is no way to tell the two apart
  from the bytes alone.

```mermaid
flowchart TD
    A[module found in proc pid maps] --> B{on-disk path? not deleted?}
    B -- no --> ST_nofile[state: nofile]
    B -- yes --> C{path ends in .apk?}
    C -- yes --> D{stored ZIP member at file_off?}
    D -- no --> ST_apk[state: apk]
    D -- yes --> E[read proc pid mem for the module's range]
    C -- no --> F[read the backing file]
    F -- open/read fails --> ST_nofile
    F -- ok --> E
    E -- alloc or read fails/short --> ST_unreadable[state: unreadable]
    E -- ok --> G[hash PF_X PT_LOAD segments: mem vs file]
    G -- either side unhashable --> ST_unreadable
    G -- hashes equal --> ST_match[state: match]
    G -- hashes differ --> ST_differ[state: differ]
```

- **Device-verified** (`scripts/device-test.sh`'s `dump-now` tier, commit
  `e9a8d30`) against the reference app `dev.anubee.detector`: `--now --base`
  exits 0 and rebuilds its APK-embedded library into a loadable `.so`;
  `--now --check --base` reports `match` for that same library
  (`libsentinel.so`). `differ` is not exercised on-device by this tier -
  `libsentinel.so` is an ordinary compiled library that never rewrites its
  own executable memory (its only `mmap` call is `PROT_READ|PROT_WRITE`, for
  shared memory; its own `wxscan` code *detects* W^X regions in other
  processes rather than creating one itself) - so the `differ` path is
  covered only by the host tests against synthetic images
  (`tests/test_dump_check.c`).
- **Rebuild pipeline** (`src/dump/rebuild.c`): reads the raw in-memory image via
  `/proc/<pid>/mem`, fixes program-header `p_offset` fields, captures inter-segment
  gaps, un-applies `DT_RELR` and `RELATIVE` relocations, de-rebases `.dynamic`
  (restores load-time-added base address), and reconstructs a full section-header
  table. `--raw` skips the rebuild and writes the phdr-fixed image directly.
  **aarch64/ELF64 only.** Output filename: `<name>.<pid>.<base>.so`.
- **Shared `/proc/<pid>/mem` reader** (`src/common/proc_mem.c`, exported in
  `COMMON_API`): the generic `proc_mem_open` / `proc_mem_read` helpers used by both
  the dump engine's rebuild pipeline and the syscalls engine's stack symbolizer
  (which walks ART's in-process JIT debug descriptor).

### 2.1 Stack symbolizer — shared (`common/symbolize.c` + `sym_*.c`)

The symbolizer is split across cohesive files behind the private
`common/symbolize_internal.h` contract: `symbolize.c` (orchestrator + addr→sym
cache + `cfi_unwind_snapshot`), `sym_procmaps.c` (`/proc/<pid>/maps` cache and
the event-sourced maps model), `sym_elf.c` (`.dynsym`/`.symtab`/`.gnu_debugdata` +
per-module CFI cache + ELF file I/O), `sym_fdhold.c` (held file handles of mapped
libraries), `sym_jit.c` (ART GDB-JIT walk), `sym_vdso.c` (`[vdso]`), and
`sym_apk.c` (APK-embedded `.so` names). Only the `COMMON_API` symbols are
exported; everything else is localized at link.

Both `syscalls` and `funcs` resolve backtrace addresses with `sym_resolve_at`,
which takes the engine and the event's sequence number (the legacy `sym_resolve`
uses the live snapshot). For each frame address the symbolizer:

1. Looks up the mapping valid at the event's sequence number in the pid's maps
   model (or in the live `/proc/<pid>/maps` snapshot for the legacy call).
2. If the mapping has a file path and the file opens as a valid ELF, resolves via
   the ELF symbol table (`.dynsym` / `.symtab`, with `.gnu_debugdata` mini-debug-info
   if present).
3. **JIT fallback — fires for *any* executable mapping with no openable ELF**, whether
   the mapping is anonymous (empty name) or carries a kernel-assigned bracket name
   such as `[anon_shmem:dalvik-jit-code-cache]`, and first for an executable memfd
   mapping (a map event names the JIT cache `memfd:jit-cache` before ART relabels
   it). In each case the symbolizer calls
   `jit_resolve`, which walks ART's in-process `__jit_debug_descriptor` linked list
   via `/proc/<pid>/mem` to find a JIT-compiled method covering the frame address.
   A successful lookup emits the frame as `[JIT]!<method>+0x<offset>`.
4. **JIT miss on an executable bracket-name region is intentionally left uncached.**
   If `jit_resolve` finds no entry (ART has not yet published the method), the frame
   is emitted as `<mapping>+0x<offset>` without caching the negative result. This
   allows the frame to resolve correctly on a subsequent event once ART registers the
   compiled method — the descriptor is re-walked each time rather than locking in a
   miss.

AOT-compiled frames backed by OAT/ODEX/VDEX files (e.g. `base.vdex+0x..`, app
`.odex`) are shown as `file+offset`; managed-method resolution for those formats
is deferred (see [BACKLOG.md](BACKLOG.md)).

#### vDSO frames

`[vdso]` frames are named from the vDSO's `.dynsym`, read out of the target's
live memory (the vDSO is a complete, immutable ELF the kernel maps with no
backing file). A frame renders as `[vdso]!__kernel_clock_gettime+0x..`. The
parse reuses the on-disk symbol machinery (`ingest_fd_section` → `add_symbols`
→ `sym_lookup`) via `pread` on `/proc/<pid>/mem`; it writes nothing into the
target (firewall-clean) and is built once per pid.

This naming is a **backtrace-display** capability only. `syscalls` attribution
(§2) is a different matter: vDSO calls (`clock_gettime`, `gettimeofday`, ...)
resolve entirely in userspace against the mapped vDSO page and never execute
`svc`, so they never reach `do_el0_svc`/`do_el0_svc_compat` at all — invisible
to `syscalls` by construction, on either ABI, regardless of attribution rule.

#### Backtrace frame classification (what resolves, what does not)

| Region | What it is | Resolution |
|---|---|---|
| `<lib>.so!sym+off` | on-disk ELF | `.dynsym` / `.symtab` / `.gnu_debugdata` |
| `base.odex!Class.method+off` | AOT-compiled app code | **already named** via `.gnu_debugdata` mini-debug-info embedded by `dex2oat` |
| `[JIT]!method+off` | ART JIT code cache | GDB JIT descriptor walk (live memory) |
| `[vdso]!__kernel_*+off` | kernel vDSO | vDSO `.dynsym` (live memory) |
| `<lib>.so+off` (no `!`) | stripped / past-symbol-end native | no symbol exists — bare offset is the ceiling |
| `[anon:dalvik-main space]+off` | GC object heap | **not a method** — a return address here is frame-pointer-unwind noise |
| `[anon:dalvik-DEX data]+off` | dex bytecode (nterp) | **deferred** — needs the dex method resolver (Phase 2) |
| `base.vdex+off` | interpreter / quickened dex | **deferred** — dex resolver + PC-meaning research (Phase 2) |

#### DEX offset→method resolver (`src/common/dex`, Phase 2a — parser only)

The version-stable core both deferred rows above bottom out in: a pure parser
that maps a byte offset into a standard DEX image (`dex\n0NN`) to the Java method
whose `code_item.insns` covers it, returning `pkg.Class.method`. Interface:
`dex_map_build(img, len)` → `dex_map_lookup(map, off, out, outsz)` →
`dex_map_free(map)`. The map retains a private copy of the image (it never aliases
the caller's bytes) plus a sorted array of method bytecode ranges; lookup
binary-searches the ranges, then resolves names through the
`method_ids`/`type_ids`/`string_ids` tables. The DEX is target-controlled, so
every read is bounds-checked and every table index validated — a malformed entry
is skipped, a malformed header (or an allocation failure mid-build) fails the
build (`NULL`), overlapping method ranges from a crafted DEX are pruned so the
binary search stays deterministic, and no input can fault.
It has **no libbpf / `/proc` / ELF dependency and no detectability surface** (pure
parsing of bytes the caller already holds), and is host-tested against a committed
`.dex` fixture (`tests/test_dex.c`, `tests/fixtures/sample.dex`).

**Not yet wired into any capability** — the resolver has no caller, so it is
compiled only by `make test` and is absent from `build/anubee`. The
vdex-container locate, anonymous-region wiring, and `symbolize.c` integration
(emitting `base.vdex!pkg.Class.method+0x..`) land in Phases 2c/2d; CompactDex
(`cdex001`) is deferred to the code-item-decode seam. See
[BACKLOG.md](BACKLOG.md).

## 6. The `correlate` engine (uprobe + span-gated kprobe, loud)

Function→syscall correlation on a live run. One BPF object
(`src/correlate/correlate.bpf.c`) carries **both** an entry uprobe and a syscall
kprobe, sharing the per-tid span stack from `src/common/span_stack.bpf.h`:

- **Entry uprobe** (attached by the loader at each spec'd function offset via the
  shared `src/common/probe_resolve` resolver, and — as of Tier 5 — each `-I`/`-i`
  regex-resolved offset too): pushes a frame onto the per-tid span stack, assigns a
  monotonic `span_id`, records `parent_span` (the enclosing open frame), and emits a
  `func` event.
- **Span close — two paths.** Default (quiet): SP-based reconciliation, inferring
  "returned" from user stack-pointer movement (`current_sp > entry_sp`) at the next
  instrumented event — no stack tampering, but wrong on coroutines/fibers/
  stack-switching, cross-thread offload, tail calls, and same-SP recursion (CR3,
  see [BACKLOG.md](BACKLOG.md)). Opt-in accuracy path: `-R`/`--returns` attaches a
  second uretprobe (`corr_uretprobe_ret`, mirrors `funcs`' `uretprobe_open`) per
  target that fires at the real return instruction and authoritatively pops the
  span — immune to all of the above, at the cost of a second uprobe trampoline
  (bigger LOUD surface). Emits a `return` event (`span`, `entry_addr`, `retval`,
  `elapsed_ns`).
- **Span-gated `kprobe/do_el0_svc`**: reads the innermost open `span_id` for the
  tid (`span_stack_top_id`); drops the syscall if none, else emits it tagged with
  that span (number + raw `args[0..5]` + captured string/sockaddr bytes, name
  resolved host-side from the arm64 syscall table).
- **Loader** (`src/correlate/correlate.c`): reuses `src/common/launch` and
  `src/common/probe_resolve`; installs the target UID(s), attaches the entry uprobe
  (+ return uretprobe under `-R`) per resolved `(path,offset)` plus the one shared
  kprobe, then drains the ring. Uses GNU argp (`--help`/`--usage`/`--version` —
  prints `anubee correlate`); flags: `-p PID[,…]` (precise, follow-fork by default;
  `--siblings` to widen to same-UID), `-P PACKAGE`, `--siblings`, `--no-follow-fork`,
  `-e SPEC`, `-F FILE`, `-R`/`--returns`,
  `-o FILE`, `-q`. See [Attach modes](#attach-modes-launch--p-vs-pid--p). `-P`
  attach timing: `wait_for_target_mapped()` polls `/proc/<pid>/maps` (10 ms interval,
  2 s cap) for a spec'd/regex-matched library instead of a blind `sleep(1)`, attaching
  as soon as the target appears (falls through to today's behavior on timeout).
  Full `COMMON_ARGP_OPTIONS` parity: `-v`, `-J`, `-b`, `-Q` are also accepted
  alongside `-o`/`-q`, resolved via `parse_common_arg` like every other engine.
- **Output**: flat, type-discriminated JSONL via the shared serializer
  (`src/correlate/corr_emit.c`, mirrors `funcs_emit.c`) **and** a timestamped
  stdout line simultaneously — `-o` no longer implies `-q` (SYM1
  dual-channel-always); `func`/`syscall`/`return` console lines are on the
  shared `common/human_out.c` grammar (`ts_print`, own `[func]`/`[syscall]`/
  `[return]` tags — Phase 4d), and `syscalls_summary`-style teardown output
  exists here too as `correlate_summary` (spans opened / syscalls captured /
  returns captured — see §7). `-o FILE` opens the shared `anubee_sink` (8 MB
  buffered, periodic flush, `wrote N event(s)` report at teardown), matching
  `syscalls`/`funcs` — no per-event `fflush`. `func` records:
  `{"type":"func","span":N,"parent_span":M,"pid":...,"tid":...,"entry_addr":"0x...","args":["0x...",...]}`
  — args as hex strings. `return` records (only with `-R`):
  `{"type":"return","span":N,"pid":...,"tid":...,"entry_addr":"0x...","retval":"0x...","elapsed_ns":...}`.
  `syscall` records additionally carry a parallel `"decoded"` array: each element is
  string (captured path/etc.) → fd path (`render_fd`) → sockaddr (`ip:port`) →
  flag/enum expansion (`flags_decode_arg`), first that applies, `""` otherwise — same
  precedence as `syscalls`' `render_arg`. One row per event, joinable on `span`;
  syscalls are never nested inside a func record. **This same decoded data now
  also prints live** as indented `args[N] ...` lines under the console
  `[syscall]` header (`corr_decode_arg`, shared by both channels — SYM1
  Phase 2; previously the console line showed only the syscall name, the
  decoded paths/fds/sockaddrs/flags existed file-only).
- **Output-clarity rework.** `[func]` console lines resolve `entry_addr` back
  to the `mod!func` this uprobe was attached at (via the shared
  `target_registry`, the same resolver `funcs`' `[event]` line uses):
  `span=N parent=M pid=.. tid=.. mod!func @ 0xaddr`, falling back to
  `@ 0xaddr (unresolved)` when the address doesn't resolve. `[syscall]` console
  lines dropped the redundant `(nr=..)` suffix (still in the JSON record), and
  their decoded `args[N]` lines are now bounded to the syscall's real arity
  (`arg_count(nr)`, the same table `syscalls` uses) instead of always printing
  all 6 slots, so leftover register values past the real argument count no
  longer print as if they were arguments. Console-only: the JSON `syscall`
  record's `args`/`decoded` arrays are unchanged (still all 6 slots, §7).
- **Library-load records**: the same object also carries the shared
  `src/common/lib_trace.bpf.h` kprobes (uprobe_mmap/uprobe_munmap, PID-gated to
  mirror the engine's filter), emitting `{"type":"lib",...}` / `{"type":"unlib",...}`
  for every executable load/unload — to the `-o` sink, plus a timestamped
  `[lib]`/`[unlib]` console line unless `-q` (via the same shared
  `anubee_libtrace_emit_lib/unlib` `lib`/`funcs` use — SYM1 Phase 4b). These are
  kprobes only, so the loud/quiet firewall class is unchanged.
- **Robustness**: each uprobe `bpf_link` (entry and return) is tracked and
  `bpf_link__destroy`'d on teardown (not leaked to process exit). The fixed input
  caps — `-p` (64 PIDs), `-e`/`-F` (64 specs), per-pid
  attach dedup (256) — now emit a warning when hit instead of silently truncating, so
  a wide package or large `-F` file is not quietly under-instrumented. Two more
  coverage warnings, matching `funcs`/`syscalls`/`dump`/`mod`'s idiom: a non-`funcs:`
  spec line in a `-F` file is reported before the run, and any spec that never
  resolved+attached is reported after.
- **Detectability**: this object carries the uprobe, so it is the **loud** path; the
  quiet engines never load it (see §9). `--returns` adds a second uprobe trampoline
  per target (bigger surface than entry-only). Correlation is per-tid & synchronous
  (cross-thread offloaded syscalls aren't attributed); CFF-resistant; defeated by
  inlining and VM/virtualization.
- **Scope**: custom specs (`-e`/`-F`) targeting, `-p` (full)
  or `-P` (poll-timed post-launch), SP-based close by default with `-R`/`--returns`
  as the opt-in accuracy path, full syscall-arg decode (string/fd/sockaddr/flags).

### 6.1 `--returns`: return value + exact span timing (opt-in, LOUD)

Off by default; SP-based reconcile (above) is the only span-close mechanism
unless `--returns` is passed. When passed, the loader attaches a *second* BPF
program at each spec'd function's offset: a uretprobe (`corr_uretprobe_ret`,
`SEC("uretprobe")` in `src/correlate/correlate.bpf.c`), alongside the existing
entry uprobe.

- **Record**: `CORR_EV_RETURN` / `struct corr_return_event {span, entry_addr,
  retval, elapsed_ns}` (`src/correlate/correlate.h`). JSON (`corr_emit_return`,
  `src/correlate/corr_emit.c`), reusing the shared `"return"` type name
  (`TRACE_RETURN`):
  `{"type":"return","span":N,"pid":...,"tid":...,"entry_addr":"0x...","retval":"0x...","elapsed_ns":N}`.
- **Semantics - authoritative pop, SP-reconcile as backstop**: on a real
  return, `corr_uretprobe_ret` reads the top span frame, emits `retval` (raw
  `PT_REGS_RC` / x0) and `elapsed_ns` (return `bpf_ktime_get_ns()` minus the
  saved entry timestamp), then deletes the frame and pops the depth counter
  itself - this is the exact close, not an estimate. The pre-existing
  `span_stack_reconcile` SP check (used unconditionally without `--returns`)
  stays wired in as a backstop for a span whose uretprobe never fires (e.g. the
  thread exits mid-call); it still runs even with `--returns` on.
- **Scope**: `retval` is the raw return register only - no fd/string/errno
  decode. That interpretation stays parked with the other decode work above.
- **Loudness - second detection surface**: `correlate` is already loud (entry
  `BRK`). `--returns` adds a uretprobe trampoline pushed onto the *target's own
  stack* to catch the return - a second, independent thing an anti-tampering
  check on the target process could notice, beyond the entry `BRK`. Passing
  `--returns` prints a one-line stderr notice disclosing this at attach time;
  the firewall gate (`make check-firewall`, §CR1) is unaffected because
  `correlate` was already classified loud - no `capabilities.c` change.
- **Attach**: one uretprobe per resolved `(path,offset)`, attached right after
  its paired entry uprobe in `attach_uprobes_for_pid`; a failed uretprobe attach
  logs `RET FAILED` and does not fail the run (the entry uprobe for that offset
  stays attached, span-open/syscall correlation for it still works - only that
  offset's return record is missing).

## 6.5 The `trace` runner (combined kprobe + uprobe, loud if `funcs` enabled)

`anubee trace` runs the `syscalls` (kprobe), `funcs` (uprobe), and `lib` (kprobe)
engines together from a **single app launch** (or a single PID attach via
`-p`), emitting each engine's full output as an independent stream
(`syscalls`/`funcs` are not cross-correlated with each other by `trace`
itself — use standalone `correlate` for that). It owns no BPF object of its
own: it is a thin coordinator (`src/trace/trace.c`) over the engines'
setup/run/teardown phases (§1), driven by a `struct engine engines[3]`
descriptor table (`trace.c:176-183`) so the build/arm/launch/drain/teardown/
merge phases are one loop over the table (`cmd_trace`, `trace.c:186`) instead
of a block per engine.

**`correlate` and `dump` are not composable into `trace`** (a prior revision
did compose them; both were removed — see BACKLOG.md's dump/correlate-removal
entry). `correlate` is itself a funcs+syscalls fusion — joining it into this
same launch would double-instrument the same targets, and it needs a
post-launch uprobe attach (the PID is only known after `anubee_launch_app`
returns) that doesn't fit `trace`'s "arm every engine before the one launch"
invariant. `dump` is a batch engine — rebuilt `.so` files, not a JSONL event
stream, so it never fit the "drain ring buffers concurrently" model either.
Run either standalone (`anubee correlate` / `anubee dump`) alongside `trace` if
you need them.

- **Why a coordinator (not a fused probe):** each real engine keeps all its
  features (return values, typed args, modules, sockaddr/fd decode, stack-origin
  filter, snapshots). The blocker to running them as multiple processes was the
  launch race — each force-stops + relaunches the app and arms its UID filter
  before launch. `trace` resolves the UID once (or skips resolution entirely in
  `-p` PID-attach mode), calls each requested engine's `*_setup` (arms
  probes/UID but **does not** launch), then `anubee_launch_app` **once** (skipped
  in `-p` mode — the target is already running), then drains all ring buffers
  on one pthread per engine against a shared `volatile sig_atomic_t` stop flag,
  and tears all of them down.
- **Coordinator mode plumbing:** `struct anubee_run_ctx` (`src/common/launch.h`)
  carries the pre-resolved UID + package into each `*_setup`; the engines pre-fill
  their package name from `rc->pkg` before calling `argp_parse`, so no `-P` flag
  appears in any engine's own argv in launch mode. In `-p` attach mode `rc`
  stays zeroed and `trace` instead injects `-p <csv>` into each requested
  engine's own argv. The driver symbols (`<engine>_setup`/`_run`/`_teardown`
  for `syscalls`/`funcs`/`lib`, still declared alongside `correlate`/`dump`'s
  for other callers of the header) live in `src/common/engine_driver.h` (AA3)
  and are kept global through the partial-link so `trace.part.o` can call
  them (see the `*_DRIVER` `--keep-global-symbol` lists in the Makefile).
- **No section markers.** Every flag is recognized by its own letter/name and
  routed to whichever engine(s) understand it; presence of an engine-unique
  flag (`--syscalls`/`-s`/`-x`/`-l` for `syscalls`, `-S`/`-c` for `funcs`, `--lib` for
  `lib`) enables that engine. A top-level `-e SPEC`/`-F FILE` is classified by
  its `KIND:` prefix (`classify_spec`, `trace.c:94`) and routed the same way —
  `syscall:`/`lib:` → `syscalls`, `funcs:`/unprefixed → `funcs` — with the
  original token appended **verbatim** to that engine's argv, so its own
  `argp` parses exactly what it would have gotten before this rework; a
  `mod:` spec is a hard error (`mod` isn't a trace engine). Shared flags
  (`-v`/`-q`/`--siblings`/`--no-follow-fork`) broadcast to every enabled
  engine; `-b`/`-Q`/`--snapshot` broadcast to `syscalls`/`funcs` only (`lib`
  has neither). See `docs/engines.md` for the full flag table.
- **`-a` removed, `--syscalls` added (2026-07-18).** `-a` used to double as the
  switch that enabled the `syscalls` engine with no filter; it is gone
  everywhere, including here. The bare `--syscalls` flag now enables the
  syscall stream at its capture-all default (`-s`/`-x`/`-l` still narrow it).
  Scripts invoking `anubee trace ... -a` must switch to
  `anubee trace ... --syscalls`; `-a` is no longer a recognized token and
  aborts with `trace: unrecognized argument '-a'`.
- **CLI:** `anubee trace (-P <pkg> | -p <pid[,pid…]>) [-o <prefix>] [-A <act>]
  [-v] [-q] [-b MB] [-Q MB] [-e SPEC]... [-F FILE]... [-l PATTERN]... [--syscalls] [-s
  LIST] [-x LIST] [-S] [-c] [--snapshot|--no-snapshot] [--lib]`. With `-o`,
  each engine writes its own file (`<prefix>.syscalls.jsonl` /
  `<prefix>.funcs.jsonl` / `<prefix>.lib.jsonl`) — no shared `FILE*` — plus a
  merged `<prefix>` combining all three (`jsonl_merge`, `trace.c:341`), all
  ingestable by the unified MCP today. At least one engine must end up
  enabled or `trace` errors.
- **Operational notes:** without `-o`, requested engines print to stdout from
  their own threads and the text interleaves — `trace` warns and `-o` is
  recommended. A first Ctrl-C stops cleanly; a second force-quits (`_exit`), matching the
  standalone engines. The `syscalls` ring drain bails on the coordinator's stop
  flag (`g_stop`), so shutdown is prompt even under a syscall flood.
- **Detectability:** loud only if `funcs` ends up enabled — it loads the
  `funcs` uprobe (entry `BRK`) alongside the `syscalls` kprobe, so a run
  needs `funcs` in the mix to leave the stealthy side of the firewall (§9).
  `capabilities.c` marks `trace` as writing target memory whenever `funcs` is
  armed.

## 6.6 The `mod` analyzers (`anubee mod`)

`anubee mod <name>` runs a lightweight standalone analyzer that owns its own BPF
object — no shared skeleton with `funcs`. Several analyzers run together via
repeated `-m`; a name given more than once (positional + `-m`, or `-m` + a `-F`
`mod:` line) runs once with a warning, since each analyzer owns static skeleton
state (`src/modules/mod_names.c`). All analyzers share one `-o` sink written only
by the dispatcher's poll thread: work that isn't a ring callback (a map scan, a
`dumpsys` result) goes through the analyzer's optional `tick` hook
(`anubee_analyzer_t`, run once per poll pass by `anubee_rb_poll_multi_cb`), never
straight from a background thread. Available analyzers:

- **`proc-event`** — fork/exit tracepoints (stealthy: zero uprobes). Process
  spawns only: the fork hook is `tp_btf` and skips children whose `pid != tgid`
  (thread creation fires the same tracepoint), as the exit hook skips
  non-main-thread exits. Wires
  `sym_flush_pid` on `ANUBEE_EVENT_PROC_EXIT` for prompt per-pid symbol-cache eviction.
- **`execve`** — execve kprobes (stealthy: zero uprobes). Captures exec events for
  child-process correlation. Each run is tagged by `src/modules/execve_classify.c`
  (record field `flags`): `root` (su, magisk, KernelSU/APatch daemons, busybox,
  resetprop), `recon` (getprop, id, dumpsys, `pm list`, `settings get`,
  `content query`, which ...), `tamper` (setenforce, mount, setprop, iptables,
  `pm install/grant/disable`, `settings put` ...), `control` (am, input,
  screencap, cmd, svc, monkey ...), `shell`, `app_dir` (binary in an
  app-writable folder -- `/data/data`, `/data/user`, `/data/local/tmp`,
  external storage -- or a relative path) and `memfd` (run from
  `/proc/self/fd/N` / `/dev/fd/N`). Multi-call binaries (toybox, toolbox,
  busybox) are classified by their applet, and the commands inside
  `sh -c "..."` / `su -c "..."` (split on `;`, `&`, `|`) count too.
  `argv_truncated` marks a run whose argv didn't fit: more than 8 arguments,
  an argument over 127 bytes, or a path over 127 bytes (the kernel side
  checks the byte after the buffer). The summary carries the union of flags
  per binary. Each run also carries its outcome (see **Syscall outcomes**
  below): a shell or `Runtime.exec` PATH search shows up as one failed
  `ENOENT` attempt per directory before the one that runs, and the summary
  counts `failed` per binary.
- **`prop-read`** — Android `__system_property_*` libc uprobes (**loud**: writes a
  `BRK` into the target's libc pages). Each property is classified
  (`src/modules/prop_read_classify.c`) as a `root` check (ro.debuggable,
  test-keys, verified boot, bootloader lock, adbd, magisk/KernelSU/Xposed
  props), an `emulator` check (qemu/goldfish/ranchu, genymotion, vbox,
  hardware/board names, empty baseband) or `device` fingerprinting (model,
  serial, SIM operator, timezone/locale, SDK); `rasp` is true for any of the
  three. bionic's own startup reads (GWP-ASan, fdsan, MTE, `ro.arch`,
  libnetd_client) are hidden from the summary table (kept in the JSON).
  Blind spot: `android.os.Build.*` fields are filled once in zygote, before
  any app exists, so an app reading `Build.MODEL` / `Build.FINGERPRINT` /
  `Build.HARDWARE` touches no property and is invisible here; only explicit
  `SystemProperties.get` / `__system_property_get` / `getprop` calls show.
- **Syscall outcomes (`execve`, `file-access`)** — the entry kprobe records the
  call; a kretprobe on the same syscall (still stealthy: kernel-side only)
  sends just the return value, and only for threads whose entry was recorded
  (`src/modules/sysret.bpf.h`'s per-tid `sysret_armed` map), so it adds no
  volume for calls the gate dropped. Userspace holds each entry until its
  thread's result arrives (`src/modules/sysret_pend.c`; a thread has one
  syscall in flight) and emits the two as one record: `"result":N` (fd, or 0
  for exec) or `"result":-N,"error":"ENOENT"`; `"result":null` when the
  result never arrived (lost, or the run ended first -- nothing is dropped
  waiting for it). execve frames are symbolized when the entry is handled,
  not after, because a successful exec has replaced `/proc/<pid>/maps` by
  the time it returns. A multithreaded exec that succeeds changes the
  thread's id to the pid, so its result can't be paired: that record shows
  `null`.

```mermaid
sequenceDiagram
    participant K as entry kprobe
    participant R as kretprobe
    participant U as analyzer (userspace)
    K->>U: entry event (tid, path/argv) + arm tid
    Note over U: held per tid
    R->>U: result event (tid, ret) -- armed tids only
    U->>U: one record with "result"
```

- **`file-access`** — `openat`/`openat2` kprobes (stealthy: zero uprobes), gated
  in-kernel to 5 fixed path prefixes (external storage, `/data/data`,
  `/data/user`, `/proc`) to keep ring-buffer volume sane. Userspace classifies each hit
  into external-storage / known-media-subdir / credential-shaped-filename /
  foreign-app-private-dir categories (`src/modules/file_access_classify.c`),
  using the launched package name (or a best-effort `/proc/<pid>/cmdline`
  resolve in `-p` PID-attach mode) to tell "own sandbox" from "foreign app
  probe." Opens in the app's own data folder are tagged `own_app_dir` and
  hidden from the console and summary table unless `-v` (they are the bulk
  of every app's opens; the JSON keeps them). `/proc` is gated in too and
  classified by `fa_classify_proc`; only anti-analysis-shaped reads are kept:
  `proc_self` (own `maps`/`smaps`, `status` and `task/*/status` for
  TracerPid, `task/*/comm` *read* for Frida's thread names, `fd`, `mounts`,
  `mem`, `environ`), `proc_other_process` (another process's
  `/proc/<pid>/` -- process scanning) and `proc_system` (`net/` for Frida's
  port, `cpuinfo`, `tty/drivers`, `version`, `mounts`, `modules`). Ordinary
  reads (`stat`, per-thread `stat`, `cmdline`, `meminfo`, `pagemap`, comm
  *writes* = a thread naming itself) are dropped. The summary collapses the
  own pid to `self` and thread ids to `*`. Known limitation: dirfd-relative
  opens with a relative pathname aren't resolved to an absolute path and are
  silently dropped; `stat`/`access` probes (RootBeer-style `su` file checks)
  aren't opens and aren't seen (see BACKLOG.md).
- **`massdelete-detect`** — `renameat`/`renameat2`/`unlinkat` kprobes (stealthy:
  zero uprobes), gated in-kernel to external storage only. Tracks a per-process
  sliding-window touch counter + bounded path-hash ring; when 20 touches land
  within 10 seconds, userspace estimates how many were distinct files
  (`src/modules/massdelete_detect_classify.c`) and only alerts when most of
  them are genuinely different files (not one file touched repeatedly).
  Also checks and surfaces whether the traced app holds
  `MANAGE_EXTERNAL_STORAGE` ("All files access"), since scoped storage
  (Android 11+) otherwise blocks this signal outright. Known limitations:
  doesn't detect screen-lock/overlay-style extortion, evadable by throttling
  below the threshold, no exact same-file pairing across a rename and a
  later unlink; a UID/PID-gated trace is structurally blind to any app that
  deletes via MediaStore's trash API (`IS_TRASHED`) rather than direct file
  I/O — the real `renameat` runs under MediaProvider's UID, not the calling
  app's (confirmed on-device: Files by Google's "delete" never fires this,
  regardless of `MANAGE_EXTERNAL_STORAGE`, because it soft-deletes via
  MediaStore either way) (see BACKLOG.md).
- **`exfil-detect`** — `openat`/`openat2`/`sendto`/`write`/`writev`/`sendmsg`/
  `sendmmsg`/`sendfile64` kprobes
  (stealthy: zero uprobes). Arms a per-process state on a
  media-subdir- or credential-shaped-filename read (reusing `file_access`'s
  pattern lists, ported into BPF -- see `src/common/path_gate.bpf.h`'s
  `path_has_component`), then accumulates outbound byte volume. A send counts
  only if its fd resolves (fd table → `struct socket` → `struct sock`) to a
  socket whose connected peer is a non-loopback IPv4/IPv6 address
  (`src/modules/exfil_detect_addr.h`), or `sendto`/`sendmsg` names such a
  destination explicitly. `sendmsg` sums the message's iovecs, `sendmmsg` the
  first 8 messages (destination from the first), `sendfile` its `count` (a
  file streamed to the socket without passing through user memory). AF_UNIX traffic (logd, dnsproxyd, fwmarkd) never counts, sockets
  connected before attach are still seen, and the alert's `dest` is the peer
  of the send that tripped it. Crossing 512 KiB within 30 seconds of the arming read emits
  an alert -- byte volume to *any* destination, not distinct-destination
  count, since realistic exfiltration is usually one C2 endpoint receiving
  a large payload rather than many small sends to many hosts. Known
  limitations: contacts/SMS/call-log exfil is invisible (Binder-mediated,
  same structural blind spot as `massdelete-detect`'s MediaStore gap);
  byte counts are requested length at syscall entry, not kretprobe-verified
  delivered length (a failed/blocked send still counts); threshold evadable
  by throttling/chunking (see BACKLOG.md).
- **`accessibility-detect`** — what the app's own Accessibility Service *does*
  (stealthy: kprobe, zero uprobes). Accessibility abuse is the dominant technique
  behind current Android banking trojans (Mamont, Hook, Anatsa, ToxicPanda, RatOn,
  TrickMo): overlay-credential harvesting, automated-transfer-system fraud, screen
  reading, security-prompt bypass. A service does all of that through
  `android.accessibilityservice.IAccessibilityServiceConnection`, so a call on that
  interface means the service is live and working, not merely granted.
  `kprobe/binder_transaction` (as `binder-api`) reads the sender's Parcel head into
  a per-CPU scratch buffer and FNV-1a-hashes the interface token
  (`src/modules/binder_token.bpf.h`, source-shared with `binder-api`); only calls
  whose hash matches the one userspace armed (`binder_descriptor_hash`) count. The
  first `(process, code)` is sent up, repeats are counted in `a11y_counts`. Userspace
  names the code from the framework jars (`binder_names_load_device`) and maps the
  method to a category (`accessibility_detect_classify.c`): `screen_read`
  (`getWindows`, `findAccessibilityNodeInfo*`, `findFocus`...), `action`
  (`performAccessibilityAction`: clicks, set text), `gesture` (`dispatchGesture`),
  `global_action` (`performGlobalAction`: back/home/notifications), `screenshot`
  (`takeScreenshot*`), `input_method` (keyboard switching); everything else is
  `other` (counted, never alerted). One alert per (process, category); the
  summary has per-category call totals. The `settings get secure
  enabled_accessibility_services` grant check is still made once at attach and
  carried as `granted`. Replaced the v1 signal (a burst of 50 Binder calls to
  `system_server` in 5 s), which fired on ordinary apps. Limitations: a
  legitimate accessibility tool (TalkBack, password managers, automation apps)
  produces the same calls — the categories say what the service did, not why;
  the grant is checked only at attach (`perm-watch` tracks changes); an OEM
  build that renames the interface's descriptor would need the name updated.
- **`fileless-detect`** — executable memory with no file behind it: native
  packers/unpackers, in-memory second stages, exec-from-memfd (stealthy:
  kprobes only, zero uprobes). Three signals, each its own event `kind`:

  ```mermaid
  flowchart LR
    A["kprobe+kretprobe do_mmap<br/>anonymous + PROT_EXEC"] --> P[(pending_map)]
    P -->|"tick, after 250 ms"| N{"region name in<br/>/proc/pid/maps<br/>ART's?"}
    N -->|no| R[anon_exec_mmap]
    M["kprobe security_file_mprotect<br/>anon / shared-anon / memfd<br/>gaining PROT_EXEC"] --> K{"vma name<br/>ART's?<br/>(read in kernel)"}
    K -->|no| R2[mprotect_exec]
    F["kprobe security_mmap_file<br/>memfd + PROT_EXEC"] --> R3[memfd_exec]
    R & R2 & R3 --> S["first bytes → content elf/zero/data<br/>copy + SHA-256 saved"]
  ```

  - `anon_exec_mmap`: `do_mmap` entry/return (the file argument is NULL for
    `MAP_ANONYMOUS`, private or shared) records the region in `pending_map`;
    the dispatcher `tick` (every 100 ms, the `-o` sink's single writer)
    graduates entries older than 250 ms after reading the region's name from
    `/proc/<pid>/maps` -- the name the kernel actually holds, whichever call
    set it -- and drops ART's.
  - `mprotect_exec`: `security_file_mprotect` on a region that wasn't
    executable, is anonymous, anonymous-shared (`dev/zero`) or a memfd, and
    gains `PROT_EXEC`. Anonymous memory starts zeroed, so code was written
    into it first -- the write-then-execute step of an unpacker (the idea of
    Tracee's `mem_prot_alert`, reimplemented). The region name is read from
    `vma->anon_name` in the kernel. Real files are skipped (text
    relocations).
  - `memfd_exec`: `security_mmap_file` mapping a memfd executable -- also how
    `execve` of a memfd (`fexecve`) maps its segments.

  ART's own regions are recognised by name: anonymous/shmem regions named
  `dalvik-*` (on Android 16 the JIT caches are
  `[anon_shmem:dalvik-jit-code-cache]` / `dalvik-zygote-jit-code-cache`) and
  the memfd caches `jit-cache` / `jit-zygote-cache`. This replaced v1's
  matching of a following `prctl(PR_SET_VMA_ANON_NAME)` call by exact address.
  Each alert reads the region (through `/proc/<pid>/mem`, or the memfd through
  `/proc/<pid>/fd`), classifies its first bytes (`content`: `elf`, `zero`,
  `data`) and saves a copy as `<pid>-<start>.bin` / `<pid>-memfd-<ino>.bin`
  in the payload store shared with `dexload-detect`; regions with no
  non-zero byte (nothing written yet) and regions over 64 MiB aren't saved,
  and at most 32 copies are kept per process. The console prints the first 10
  alerts per process; JSON gets every one. Not `DexClassLoader`/DEX loading,
  which runs through ART's own regions (`dexload-detect`). Verified on
  Android 16: no alerts from Settings, Chrome or YouTube launches. Known
  limitations: a non-ART JIT inside the app's own process (Unity/Mono,
  Flutter debug builds, an in-process V8) alerts -- Chrome/WebView run V8 in
  a separate sandboxed process, outside the traced UID; a payload that names
  its region `dalvik-*` (or its memfd `jit-cache`) is excluded the same as
  ART; an anonymous mapping copied at graduation may not hold its final
  contents yet (a later `mprotect_exec` would not fire if it was created
  executable); code reached by remapping an existing executable file mapping
  isn't covered.
- **`screencapture-detect`** — how far a screen-capture attempt got, per
  process, as stages (stealthy: kprobe + dumpsys poll, zero uprobes). Targets
  the live-screen-streaming-to-C2 technique behind OverlayPhantom and other
  current Android banking trojans.
  - `fgs_declared`: a userspace thread polls `dumpsys activity services <pkg>`
    once a second for a `ServiceRecord` of the package with
    `isForeground=true` and the `FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION`
    bit (`0x20`) in `types=0x..` (`src/modules/screencapture_detect_parse.c`),
    handing a new session to the dispatcher `tick` (the `-o` sink is
    single-writer). Android 14+ requires this service before capture, and it
    runs while the consent prompt is up -- so it shows the attempt even if the
    user declines. Needs a package (`-P`/`-A`/launch).
  - `projection_start`: the app's `IMediaProjection.start` call (consent
    given, capture live).
  - `virtual_display`: `IDisplayManager.createVirtualDisplay`, the screen
    mirrored into the app's surface; reported only after one of the stages
    above, since apps also create virtual displays for Presentation/casting.

  The Binder stages use the same machinery as `accessibility-detect`:
  `kprobe/binder_transaction`, token hash (`binder_token.bpf.h`) checked
  against the two armed interfaces, first `(process, interface, code)` sent
  up, names from the framework jars. One record per (process, stage);
  `fgs_declared` again per new session. Observed order on a real recording:
  `IMediaProjection.start` → `getDisplayId` → `createVirtualDisplay`, then
  the codec pipeline. Replaced a passive count of Binder calls to
  `system_server`, which said nothing about capture. Limitations: legitimate
  screen-share/remote-support/recorder apps produce the same stages; a
  session shorter than the 1 s poll can miss `fgs_declared` (the Binder
  stages are still seen); a privileged/OEM app capturing via
  `SurfaceControl` directly (no `MediaProjection`) shows no Binder stage;
  proves capture ran, not that frames left the device.
- **`binder-api`** — the Android-API view of the app: which Binder interfaces
  and methods it calls (stealthy: kprobe, zero uprobes). `kprobe/binder_transaction`
  runs in the sender's context with `tr` (the kernel's copy of the caller's
  `binder_transaction_data`), so `tr->data.ptr.buffer` points into the sender's
  own Parcel; the BPF side reads its first 1 KiB with `bpf_probe_read_user`
  (after stripping the arm64 top-byte pointer tag, which the uaccess check
  rejects) straight into a reserved ring-buffer event. An AIDL Parcel starts
  with the interface token (`writeInterfaceToken`: int32 policy, int32
  work-source uid, int32 `SYST`/`VNDR`, String16 descriptor); the kernel
  FNV-1a-hashes it, and only the first `(tgid, token, code)` is submitted --
  repeats are counted in `binder_api_counts` and the event discarded. Tokens
  in `binder_api_always` (userspace puts `android.content.IContentProvider`
  there) are submitted on every call. Userspace decodes the token
  (`src/modules/binder_api_parse.c`) and names `code` from the device's own
  framework jars (`/system/framework/framework.jar` +
  `/apex/*/javalib/framework-*.jar`, mmapped; ~14.5k names in ~20 ms on
  Android 16): each AIDL `<Iface>$Stub` class's `TRANSACTION_<method>`
  constants and each hand-written interface's `<NAME>_TRANSACTION` constants,
  read from the DEX `static_values`, keyed by the class's
  `DESCRIPTOR`/`descriptor` string constant when it has one (the wire token
  can differ from the class name). Jars are walked via the zip central
  directory, since their entries use data descriptors. For
  `IContentProvider`, the URI (a UTF-8 `content://` String8 as Android 16
  marshals `Uri`; UTF-16 fallback) or the `CALL` authority/method/arg
  (String16s before the extras `BNDL`) is extracted. Approach credit:
  WOOTdroid / WDBind (interface token + transaction code → API method),
  reimplemented. Known limitations: native-only interfaces (C++ AIDL in
  `libgui`, HALs) and app-private AIDL are unnamed (`#code`); a `Uri`
  marshalled as split parts isn't decoded; Parcel contents beyond 1 KiB
  aren't seen; replies (return values) aren't decoded.
- **`dexload-detect`** — payload files the app drops, and what happens to
  them (stealthy: kprobes only, zero uprobes). Three hooks, all keyed by the
  file's `(device, inode)` so a rename keeps matching:

  ```mermaid
  flowchart LR
    W["kprobe/vfs_write<br/>offset 0, regular file,<br/>DEX/CDEX/ZIP/ELF magic"] -->|insert dexload_files| D[drop]
    M["kprobe/security_mmap_file<br/>any process maps it"] --> L["load<br/>(again once PROT_EXEC)"]
    U["kprobe/security_inode_unlink"] --> X[delete]
    D --> L --> X
    L --> S["userspace saves a copy<br/>+ SHA-256"]
    X --> S
  ```

  - **drop**: the traced app's `write()`/`pwrite64()` at offset 0 of a
    regular file starts with `dex\n`, `cdex`, `PK\3\4` or `\x7fELF` (the
    idea of Tracee's `magic_write`, reimplemented). Userspace re-checks the
    header (a DEX needs its 3-digit version). DEX/CDEX/ELF drops alert; a ZIP
    (APK/JAR/any zip) is recorded silently and alerts when it is mapped.
  - **load**: any process -- not only the target, so a helper process
    loading the payload counts -- maps a dropped file (`security_mmap_file`:
    ART maps a DEX/APK it loads, the linker maps a `.so`, exec maps a
    binary). Reported once, and once more if a later mapping is executable.
  - **delete**: the file is unlinked; `after_drop_ms` gives the drop→load and
    drop→delete timing.
  - **memload**: a DEX ART holds only in anonymous memory. `kprobe` on
    `__arm64_sys_prctl` catches ART's `MemMap` naming the region
    (`PR_SET_VMA_ANON_NAME`): `dalvik-DEX data` is what
    `InMemoryDexClassLoader` (and other byte-array loads) produces;
    `dalvik-classes*.dex extracted in memory from <file>` is a compressed DEX
    ART unpacked. ART names the region before copying the DEX in, so the
    dispatcher tick reads the header through `/proc/<pid>/mem` every 100 ms
    until it is a valid DEX (magic + version, `header_size` 0x70, endian tag,
    `file_size` within the region), for up to 2 s (once more at teardown),
    then saves `file_size` bytes as `<pid>-mem-<addr>.dex`. The full region
    name comes from `/proc/<pid>/maps`; extractions from read-only system
    partitions (`/system`, `/system_ext`, `/product`, `/vendor`, `/odm`,
    `/apex`) are the platform's own code and dropped -- on the test phone
    every app gets two for an OEM framework jar. The kernel caps an anon
    region name at 80 bytes, so for a typical app path (`/data/data/<pkg>/
    cache/<n>.jar`) ART's naming `prctl` fails with `EINVAL` and the region
    stays **unnamed** in maps. The kprobe runs on entry, before that check,
    so the event carries the whole name (up to 768 bytes across `comp[]`),
    and userspace uses it when maps shows no name (`dl_memload_name`). That
    is how a jar loaded and deleted within a few ms still gets its DEX saved:
    as a `memload` record whose `path` is the jar.
  - **Saving against a fast delete.** A dropper can load and delete its
    payload within a few ms (seen live: 2 ms), before userspace handles the
    load. When the drop is handled the file is opened and the fd kept (*pinned*);
    an fd outlives the unlink, so `load`/`delete`/teardown copy from it (the
    copy is taken then, so the file is complete). Closed once saved. A jar
    deleted before even its drop is handled is covered by the memload record
    of its unpacked DEX (above); a plain DEX file that fast is lost.

  The path is rebuilt in the kernel from the file's dentry chain, crossing
  mount points to the root of the writer's mount namespace (`bpf_loop`, up to
  16 components); inside an app's namespace, `/data/user/0/<pkg>` shows as
  its real location `/data/data/<pkg>`. A copy of each payload is saved as
  `<pid>-<inode>.<dex|cdex|zip|so>` in `<-o file>.payloads/` (or
  `/data/local/tmp/anubee-payloads/` without `-o`), mode 0600, with its
  SHA-256 in the event and summary. Saving happens on load or delete, trying
  in turn: the path, `/proc/<pid>/map_files/<range>` (still mapped after
  unlink -- the usual "load then delete" case), and the process's open fds;
  each candidate is checked against the inode. Payloads never loaded or
  deleted are saved at teardown; files over 256 MiB are not saved. Reading the
  copy is anubee's own file I/O -- nothing touches the target's memory.
  Tracing a package that shares the system UID (Settings runs as `system`)
  also traces `system_server` and the package installer, so app installs
  and updates show up as zip drops/loads. Limitations: a payload deleted
  before anything maps it, and not held open, can't be saved (opt-in hard-linking is a possible fix); writes via
  `writev`, `sendfile`/`copy_file_range`, `io_uring` or `mmap` stores, and
  payloads that start with a non-matching header (encrypted, then decrypted in
  memory) aren't seen as drops; `InMemoryDexClassLoader` never writes a file
  (see `memload` above); legitimate apps that extract native
  libraries (SoLoader/ReLinker), dynamic feature modules or plugin
  frameworks produce the same events.
- **`net`** — who the app talks to over the network, and how much (stealthy:
  kprobes only, zero uprobes). One flow per outbound IPv4/IPv6 socket,
  keyed by its kernel `struct sock`:

  ```mermaid
  flowchart LR
    S["kprobe/tcp_sendmsg<br/>udp_sendmsg / udpv6_sendmsg"] -->|first send: insert flows,<br/>first 2 KiB sent| O["open<br/>+ host: SNI / HTTP Host / DNS qname"]
    S -->|every send| TX[tx +=]
    R["kprobe/__tcp_cleanup_rbuf<br/>skb_consume_udp"] --> RX[rx +=]
    C["kprobe/inet_release"] --> CL["close<br/>tx, rx, duration"]
    U["kprobe/unix_stream_sendmsg<br/>getaddrinfo / gethostbyname / resnsend"] --> D["dns (netd)"]
  ```

  - **open**: the first send of a traced process on a socket whose peer is
    not loopback/unspecified creates the flow and ships the first bytes
    sent (up to 2 KiB). Userspace (`src/modules/net_parse.c`) names the
    host: the `server_name` of a TLS ClientHello, the `Host:` header of a
    plaintext HTTP request, or the question of a DNS query to port 53 (an
    app's own resolver, e.g. Chrome's). Each new (proto, dest, host) prints
    one line.
  - **close**: `close()` of the socket (`inet_release`, IPv4 and IPv6)
    emits the totals: `tx` is bytes passed to sendmsg, `rx` bytes the app
    read (TCP, through `__tcp_cleanup_rbuf` -- `tcp_cleanup_rbuf` on
    kernels without it) or datagrams it received (UDP). An unconnected UDP
    socket that sends to a new peer closes the previous flow and opens
    another. Flows still open at the end are folded into the summary.
  - **dns**: every app resolves names by writing a command to netd's
    `/dev/socket/dnsproxyd` (`getaddrinfo <host> ...`, `gethostbyname
    <netid> <host> ...`, `resnsend <netid> <flags> <base64 query>`); the
    command is captured and the name extracted. One line per new name.
  - Pointers in user buffers carry Android's heap tag in the top byte and
    are stripped before reading (otherwise every heap buffer read fails).
  - Summary: destinations by bytes (proto, dest, host, connections, tx,
    rx), then names looked up with counts. Verified on the test phone: a
    shell client's `ping` lookup through netd, an HTTP request's Host and
    exact byte totals (device test `net`); Chrome and YouTube show their
    DNS names, TLS SNI and QUIC flows.
  - Limitations: QUIC (UDP 443) encrypts its handshake, so those flows have
    no host (the dest IP and byte totals are still there); TLS with
    Encrypted Client Hello shows the outer (public) name; DNS-over-HTTPS
    lookups are just HTTPS flows; a flow already open when tracing starts
    has no first bytes, so no host; the IP behind a looked-up name isn't
    linked to it (replies aren't decoded).
- **`perm-watch`** — the package's permission state as a timeline (stealthy:
  no BPF program at all). A background thread snapshots, every 2s, the
  package's granted install/runtime permissions (`dumpsys package`, filtered
  on-device with grep since big packages dump megabytes), app-op modes
  (`appops get`; the `;time=` suffix is dropped so normal use doesn't churn),
  Accessibility and notification-listener enablement (`settings get secure`),
  device-admin status (`dumpsys device_policy`), role holdership
  (`dumpsys role`) and installed-ness, as key=value facts
  (`src/modules/perm_watch_parse.c`), diffs it against the previous one, and
  queues the changes for the dispatcher `tick`. The first snapshot is taken in
  `setup()` (before any launch) and emitted as `baseline` records. Every shell
  read carries an end marker, so a failed or truncated read skips that
  snapshot instead of reading as a mass revoke. The dispatcher still needs a
  ring to poll, so `setup()` creates an empty BPF ring-buffer *map* (no
  program; the firewall gate maps the capability to `SKIP`). Without a
  resolvable package (`-p` on a native process) it stays inert and its
  coverage record is exempt with the reason, via the analyzer's `inactive`
  hook. Known limitations: 2s resolution (a grant and revert inside one poll is
  missed); records the state change, not the dialog or API call that caused it;
  multi-user/work-profile output is flattened into one set.

**Presets and `--no-launch`.** `triage` is a preset name, not an analyzer:
`mod_expand_presets` (`src/modules/mod_names.c`) replaces it with every
analyzer whose `mod:<name>` row in `capabilities.c` is quiet, before
de-duplication, so a loud analyzer can never enter a triage run. `--no-launch`
(with `-P`) resolves and arms the UID but skips `anubee_launch_app` -- no
force-stop, no `am start` -- so the app is traced whenever and however it
starts. Since the gate is the UID, any process of that UID already running
is traced too.

**Event timestamps.** Every mod analyzer event JSON record carries a `ts_ns`
field — nanoseconds since boot (`bpf_ktime_get_ns()`'s clock base), captured
at the moment the underlying kernel hook fired. Two exceptions: `mediaproj-
abuse`'s event is built entirely in userspace (a `dumpsys`-polling thread,
not a BPF hook), so its `ts_ns` is a `clock_gettime(CLOCK_MONOTONIC, ...)`
call at detection time, accurate only to the analyzer's 1s poll interval;
`fileless-detect`'s `anon_exec_mmap` event reuses the timestamp already
captured at the original `do_mmap` return (not the later moment the alert
graduates past its grace window), since that's the more accurate instant; `perm-watch`'s
`perm_change` records are also userspace `CLOCK_MONOTONIC` stamps, taken when
the snapshot that saw the change began (2s resolution). `ts_ns` is
boot-relative only — comparable within one run/device-boot, not across
separate runs or as wall-clock time.

**Structured output** (`-o FILE`) comes for free — each analyzer feeds `anubee_sink_t`
via `mod_emit_*` in `src/modules/mod_emit.c`, using the same shared emit path as the
other engines (see §7).

**Session summary record.** Each analyzer also prints an aggregate tally to
stdout at teardown (per-binary exec counts, RASP-flagged property reads,
file-access categories, per-pid burst stats, fork/exit totals). When `-o` is
active, the same tally is additionally written as one final `*_summary` record
(before the `coverage` footer, via the analyzer's `emit_summary` hook in
`anubee_analyzer_t` — `src/common/analyzer.h`), so the console-only table is no
longer lost from the file:
- `{"type":"execve_summary","total_execs":N,"unique_binaries":N,"flagged":N,"binaries":[{"path":..,"count":N,"suspicious":bool,"flags":["root"|"recon"|"tamper"|"control"|"shell"|"app_dir"|"memfd",..]},..]}` (per-event `execve` records gain `"argv_truncated":bool,"flags":[..]` and `"result":N|null` plus `"error":"ENAME"` on failure; summary binaries gain `"failed":N`)
- `{"type":"prop_read_summary","total":N,"unique_props":N,"rasp_count":N,"props":[{"name":..,"count":N,"rasp":bool,"category":"root"|"emulator"|"device"|null},..]}`
- `{"type":"file_access_summary","total":N,"unique_paths":N,"flagged":N,"paths":[{"path":..,"count":N,"failed":N,"categories":[..]},..]}` (per-event `file_access` records end with `"result":fd|-errno|null` and `"error":"ENAME"` on failure) (categories: `external_storage`, `media_subdir`, `credential_pattern`, `foreign_app_dir`, `unknown_self`, `own_app_dir`, `proc_self`, `proc_other_process`, `proc_system`; `/proc` paths use `self` and `task/*`)
- `{"type":"massdelete_detect_summary","process_count":N,"processes":[{"pid":N,"comm":..,"bursts":N,"max_touch_count":N,"max_distinct":N},..]}`
- `{"type":"exfil_detect_summary","process_count":N,"processes":[{"pid":N,"comm":..,"bursts":N,"max_bytes_sent":N},..]}`
- `{"type":"accessibility_detect","pid":N,"ts_ns":N,"comm":"..","category":"screen_read|action|gesture|global_action|screenshot|input_method","method":".."|null,"code":N,"granted":true|false|null}` (first call per process and category)
- `{"type":"accessibility_detect_summary","process_count":N,"processes":[{"pid":N,"comm":..,"calls":{"other":N,"screen_read":N,"action":N,"gesture":N,"global_action":N,"screenshot":N,"input_method":N}},..]}`
- `{"type":"fileless_detect","pid":N,"ts_ns":N,"comm":"..","kind":"anon_exec_mmap|mprotect_exec|memfd_exec","start":"0x..","size":N,"anon_name":"..","content":"elf|zero|data"|null,"saved":{"file":"..","sha256":"..","size":N}|null}` (`kind`, `content`, `saved` added in v2; `start` is 0 for `memfd_exec`, whose `size` is the memfd's)
- `{"type":"fileless_detect_summary","process_count":N,"processes":[{"pid":N,"comm":..,"count":N,"anon_exec_mmap":N,"mprotect_exec":N,"memfd_exec":N,"saved":N},..]}`
- `{"type":"binder_api","pid":N,"tid":N,"ts_ns":N,"comm":"..","interface":".."|null,"method":".."|null,"code":N,"oneway":bool[,"uri":".."|,"call":{"authority":"..","method":"..","arg":".."|null}]}` (first call per process/interface/method; every ContentProvider call; enum value appended after `perm_change`)
- `{"type":"binder_api_summary","processes":[{"pid":N,"calls":[{"interface":..,"method":..,"code":N,"count":N},..]},..],"content_access":[{"pid":N,"method":"QUERY","detail":"content://..","count":N},..]}`
- `{"type":"dexload_detect","pid":N,"ts_ns":N,"comm":"..","stage":"drop|load|delete|memload","kind":"dex|cdex|zip|elf","path":".."|null,"ino":N[,"start":"0x..","region_size":N],"exec":bool|null,"after_drop_ms":N|null,"saved":{"file":"..","sha256":"..","size":N}|null}` (each stage once per file; load again when first mapped executable; memload adds `start`/`region_size`, `ino` 0, `path` = the source file or null; enum value appended after `binder_api`)
- `{"type":"dexload_detect_summary","file_count":N,"untracked":N,"files":[{"pid":N,"comm":"..","kind":"..","path":"..","ino":N,"loaded":bool,"exec":bool,"deleted":bool,"memload":bool,"saved":{..}|null},..]}`
- `{"type":"net","pid":N,"ts_ns":N,"comm":"..","event":"open|close|dns","proto":"tcp|udp"|null,"dest":"ip:port"|"[v6]:port"|null,"host":".."|null,"host_source":"sni|http|dns|netd"|null,"tx":N|null,"rx":N|null,"duration_ms":N|null}` (open at a flow's first send, close with totals, dns per netd lookup; enum value appended after `dexload_detect`)
- `{"type":"net_summary","destination_count":N,"untracked":N,"destinations":[{"proto":"tcp","dest":"..","host":".."|null,"pid":N,"comm":"..","connections":N,"tx":N,"rx":N},..],"lookups":[{"host":"..","count":N,"pid":N,"comm":".."},..]}`
- `{"type":"perm_change","ts_ns":N,"package":"..","category":"permission|appop|role|accessibility|notification-listener|device-admin|installed","name":"..","change":"baseline|granted|revoked|changed","old":".."|null,"new":".."|null}` (one per fact at start, then one per change; enum value appended after `modcmp`)
- `{"type":"screencapture_detect","pid":N,"ts_ns":N,"comm":"..","stage":"fgs_declared|projection_start|virtual_display","interface":".."|null,"method":".."|null,"code":N|null}` (one per process and stage; `fgs_declared` per session, with nulls)
- `{"type":"screencapture_detect_summary","process_count":N,"processes":[{"pid":N,"comm":..,"stages":["fgs_declared",..],"fgs_sessions":N},..]}`
- `{"type":"proc_event_summary","forks":N,"exits":N,"signal_exits":N}`

Omitted entirely when the analyzer saw no relevant events (mirrors
`print_summary`'s own early-return).

`syscalls`/`funcs`/`correlate` gained their own end-of-run summaries this same
way (SYM1 Phase 5c: `syscalls_summary`/`funcs_summary`/`correlate_summary`,
§7) — same print/emit split, same omit-if-empty rule, plain text (no
box-drawing/ANSI color, unlike the tables above). **One small remaining
asymmetry, noted rather than silently glossed over:** those three call their
summary *after* the coverage report at teardown; `mod` calls it *before*.
Both orderings are harmless (the sink stays open for both calls either way)
but the two are not byte-order-identical.

**Per-analyzer loudness** is single-sourced in `capabilities.c` via the `mod:<name>`
key (see §9). `proc-event`, `execve`, `file-access`, `massdelete-detect`, `exfil-detect`,
`accessibility-detect`, `fileless-detect`, and `screencapture-detect` are kprobe/tracepoint — stealthy;
`prop-read` is a libc uprobe — loud.

**Usage:** `anubee mod <name> {-P <pkg> | -p PID[,PID...]}` (optionally `-o <file>` for structured JSONL
output; `--siblings`/`--no-follow-fork` apply in `-p` mode). `-p` skips the app launch;
`-P` launches fresh. See [Attach modes](#attach-modes-launch--p-vs-pid--p). `-m NAME` is
repeatable to run several analyzers concurrently in one process (`<name>` positionally is
still accepted for the single-analyzer case). Bare `anubee mod` and `anubee mod --list`/`-l`
print the available analyzers to stdout, one per line, each tagged `[LOUD]` or `[stealth]`
(the same `capabilities.c` lookup the dispatcher itself consults). Matching
`funcs`/`syscalls`/`dump`/`correlate`'s idiom, a non-`mod:` spec line in a `-F` file is
reported ("ignoring N spec(s) not applicable to this engine") both before the run and
again at teardown.

## 7. Unified trace schema

Every record carries a **`type` discriminator** so one consumer can ingest a mixed
stream:

**stdout vs. `-o` file — decided contract:** the two channels are intentionally
independent (SYM1 dual-channel-always, noted per-engine below and at §3.1) and are
**not required to carry the same content**. The `-o` file is the complete,
authoritative record of a run — every field this section documents, always JSONL,
regardless of `-q`/`-v`. stdout is a human-readable convenience: `-q` silences it,
`-v` widens it on some engines (e.g. `lib` adding `[unlib]` lines), and it's free to
show less than the file (e.g. `syscall` args print undecoded on the console in
places the file carries the full `decoded` array). Treat the file as ground truth;
don't assume "what printed" equals "what's in the file." (See BACKLOG.md U1/U2 for
the separate, explicitly-not-recommended idea of also unifying console *styling*
across engines — a cosmetic concern, distinct from this content-parity question.)

- `ptrace` records carry the request decoded in `decoded_args`: argument 0 renders as its
  `PTRACE_*` name (for example `{"0":"PTRACE_SEIZE"}`), or as hex when the request is not in
  the table. The pid, addr and data arguments stay raw. The decoding is shared, so `syscalls`
  (JSONL and console) and `correlate` syscall records show the same names.
- `ioctl` records carry the command name in `decoded_args["1"]` for the binder device commands
  that are stable kernel ABI: `BINDER_WRITE_READ`, `BINDER_SET_IDLE_TIMEOUT`,
  `BINDER_SET_MAX_THREADS`, `BINDER_SET_IDLE_PRIORITY`, `BINDER_SET_CONTEXT_MGR`,
  `BINDER_THREAD_EXIT`, `BINDER_VERSION`. Any other ioctl command number (including
  driver-private ones) stays raw hex, and the other ioctl arguments are not decoded.
- `anubee syscalls` records for `ioctl(fd, BINDER_WRITE_READ, &bwr)` may additionally carry a
  `binder` object when the not-yet-consumed write buffer holds a transaction:
  `"binder":{"cmd":"BC_TRANSACTION","handle":N,"code":N,"flags":"TF_ACCEPT_FDS",
  "data_size":N,"interface":"android.content.IContentProvider","method":"query",
  "strings":["settings","GET_secure"]}`. The console prints one `binder ...` detail line
  instead. Details:
  - Only the first `BC_TRANSACTION` / `BC_TRANSACTION_SG` among the first four commands of the
    write buffer is captured; earlier `BC_*` commands are skipped by their `_IOC` size.
    `BC_REPLY`, the read buffer and reply payloads are not decoded (a reply is a result, not
    the request), and a transaction beyond the fourth command of one write is not seen.
  - `data_size` is the full Parcel data length; at most the first 192 bytes are copied.
    `interface` is the Parcel interface token and `strings` holds up to six further String16
    values (each truncated to 95 characters), which typically are the call arguments (package,
    setting or service names). `interface` and `strings` are omitted when empty, and `method`
    only appears for the two interfaces whose transaction codes are stable ABI:
    `android.os.IServiceManager` and `android.content.IContentProvider`.
  - The Parcel is parsed heuristically: 4-byte aligned fields are probed and a String16 is
    accepted when its length is 1..200, it fits the captured bytes, every code unit is
    printable ASCII and it is NUL-terminated. Arguments packed as other types, beyond the
    192-byte window or with non-ASCII text are not shown; `interface` then may be empty and
    the metadata (handle, code, flags, data_size) is still present.
  - `flags` is the `TF_*` flag string (`0` when none, unnamed bits appended as hex). For other
    interfaces the transaction code is reported as a number: AIDL codes are method order and
    change between Android versions, so only the two tables above are named.
  - The object is absent for every other syscall and for ioctls whose write buffer carries no
    transaction; the existing keys and the raw `args` are unchanged.
- `anubee syscalls` emits **structured** records:
  `{"type":"syscall","id":..,"pid":..,"tid":..,"syscall":..,"args":[..],
  "string_args":{..},"fd_args":{..},"decoded_args":{..},"binder":{..},"sock_addr":..,
  "backtrace":[{frame,addr,symbol}..], "java_stack":[...]}`, plus `{"type":"stack",...}` sidecar
  snapshots emitted by `--snapshot`. `java_stack` (optional, `--snapshot` + `-o`): the managed/Java call chain
  (innermost-first, native frames elided) that issued the event, e.g. `["pkg.Inner.method","pkg.Outer.method"]`.
  Experimental/best-effort (see §managed-frame naming limits): AOT frames are reliable; interpreted frames
  inherit the documented precision/hit-rate limits (see BACKLOG). Both interpreter terminals are named
  inline, matching the `.stacks` sidecar: nterp (`nterp_chain`) and the switch interpreter
  (`ExecuteSwitchImpl` -> `shadow_frame_chain`); the latter is what carries app Kotlin, so it must not be
  omitted from the inline chain. The fragment is bounded by `ANUBEE_JCACHE_FRAG` (1 KiB); a chain that
  overflows is truncated innermost-first with a trailing `"..."` marker (never dropped whole). The
  authoritative full, untruncated native+managed walk stays in the `.stacks` sidecar `cfi_stack` record,
  joinable by `stack_id`. Stack snapshot schema:
  `{"type":"stack","stack_id":..,"pc":"0x..","sp":"0x..","fp":"0x..","lr":"0x..",
  "regs":["0x..",…],"snap_len":N,"truncated":0,"snapshot":"<base64>"}`.
  `regs` is a 31-element array of hex strings (x0..x30) representing the full GP
  register file at the trap point — the CFI initial state. `truncated` is 1 when
  `snap_len == ANUBEE_SNAP_MAX` (the chunked capture filled the whole window without
  faulting, so the stack may extend beyond what was captured = incomplete); 0 when a
  chunk faulted first (capture reached `stack_base` = all mapped stack = complete).
  `snap_len` is any multiple of `ANUBEE_SNAP_CHUNK` (4 KB). This schema is **shared** between `syscalls` (sidecar
  `<output>.stacks`) and `funcs` (`--snapshot`, sidecar `<output>.stacks`); the same
  `cfi_step` runtime driver can consume either.
- `anubee funcs` emits **structured** records into the `-o` sink:
  `{"type":"call","id":..,"pid":..,"tid":..,"ppid":..,"module":..,"symbol":..,"entry_addr":..,
  "offset":..,"args":[..],"backtrace":[{"frame":0,"addr":"0x..","symbol":".."},..],
  "java_stack":[...]}` and `{"type":"return","id":..,"pid":..,"tid":..,"module":..,"symbol":..,
  "offset":..,"retval":..,"elapsed_ns":..,"backtrace":[{"frame":0,"addr":"0x..","symbol":".."},..]}`.
  `id` is the per-call span id shared by a CALL and its matching RETURN (parity with
  `syscalls`' `id`; `0` = span-depth cap hit, call untracked/unpaired — see §3.1)
  (see §3.1). Both CALL and RETURN carry a `backtrace` array with resolved `symbol`
  per frame (caller-resolved via `sym_resolve`, same as the console — see §3.1).
  `java_stack` (optional, `--snapshot` + `-o`):
  the managed/Java call chain (innermost-first, native frames elided) that issued the event, e.g.
  `["pkg.Inner.method","pkg.Outer.method"]`. Experimental/best-effort (see §managed-frame naming limits):
  AOT frames are reliable; interpreted (nterp) frames inherit the documented precision/hit-rate limits (see BACKLOG). The authoritative full native+managed walk
  stays in the `.stacks` sidecar `cfi_stack` record, joinable by `stack_id`. `funcs` now also writes
  `{"type":"cfi_stack"}` records to its sidecar (parity with syscalls). The `-o` file receives structured records
  in addition to human-readable console output — `-o` and stdout are independent channels
  (SYM1 dual-channel-always); pass `-q` alongside `-o` for file-only output.
  Output is always JSONL (line-delimited records without a `[…]` wrapper) —
  SYM1 Phase 5a made this the uniform default across every engine; `-J`/`--jsonl`
  is accepted but a no-op.
  MAP/UNLIB records are emitted as `{"type":"lib",...}` / `{"type":"unlib",...}` (see §3.1).
  SPAWN/PROC_EXIT/EXECVE/PROP structured records are a follow-on.
- `anubee correlate` emits **structured** records into the `-o` sink (full prose description,
  including the console-line grammar, in §6): a `func` record per span opened —
  `{"type":"func","span":..,"parent_span":..,"pid":..,"tid":..,"entry_addr":"0x..",
  "ktime":..,"args":["0x..",...]}`; a `syscall` record per syscall attributed to the
  innermost open span on its thread —
  `{"type":"syscall","span":..,"pid":..,"tid":..,"ktime":..,"nr":..,"syscall":..,
  "args":["0x..",...],"decoded":["..",...]}` (`decoded` mirrors `syscalls`' `render_arg`
  precedence: string/fd/sockaddr/flags, `""` otherwise, one entry per `args[i]`); and,
  only when run with `-R`/`--returns`, a `return` record per span closed —
  `{"type":"return","span":..,"pid":..,"tid":..,"entry_addr":"0x..","retval":"0x..",
  "elapsed_ns":..,"ktime":..}`. **No `correlate` record type carries a `backtrace`
  array** (verified against `corr_func_event`/`corr_syscall_event`/`corr_return_event`,
  `src/correlate/correlate.h`) — unlike `syscalls`/`funcs` above, `correlate` tracks
  call/return via a per-tid span stack (`span`/`parent_span` IDs, §6), not a captured
  stack snapshot; a consumer wanting the call chain joins `span`→`parent_span` across
  `func` records instead. MAP/UNMAP records are the same shared `{"type":"lib",...}` /
  `{"type":"unlib",...}` as `lib`/`funcs` (see §3.1). The end-of-run
  `{"type":"correlate_summary",...}` record is covered in the shared summary bullet below.
- `anubee lib` emits **structured** library-load records via `-o` (from the
  shared emitter, also used by `funcs`/`correlate` for their own MAP/UNMAP
  events):
  `{"type":"lib","pid":..,"tid":..,"ppid":..,"library":..,"start":..,"end":..,
  "pgoff":..,"inode":..[,"soname":..]}` and `{"type":"unlib","pid":..,"tid":..,"start":..,
  "end":..}`. (`anubee dump` uses the same shared `lib_trace` probe internally
  for path resolution, but does not itself emit `lib`/`unlib` JSON records —
  see the `dump` manifest schema below instead. This correction is
  independent of SYM1: the doc previously claimed `dump` also emitted
  `lib`/`unlib` records, which was never true.) Every engine's `lib` record
  for a mapping out of an APK (`extractNativeLibs=false`) carries `soname`,
  the inner `.so` name, when the mapping's file offset (`pgoff` times the
  runtime page size) falls inside a stored `lib/*/*.so` entry of that APK
  (`apk_so_at_pgoff`, `common/sym_apk.c`); otherwise the field is omitted.
  Only `anubee lib` also emits
  `{"type":"lib_packed","apk":..,"soname":..,"offset":..,"size":..}` (MT3) the
  first time such an app maps a `.so` straight out of an APK: one record per
  packed native the ZIP central directory lists inside that APK, deduped
  per-APK via `mark_apk_seen`.
- `anubee dump` emits **structured** manifest records via `-o` (SYM1 Phase 3 —
  `dump` previously had no `-o`/JSON output at all): one
  `{"type":"dump","module":..,"path":..,"base":"0x..","pid":..,"raw":bool}`
  record per module actually written to disk (`dump_emit.c`), always JSONL.
- `anubee syscalls`/`anubee funcs`/`anubee correlate` each emit one end-of-run
  **summary** record at teardown (SYM1 Phase 5c, mirrors `mod`'s
  `*_summary` records — §6.6 — but plain text on stdout, no per-name tally
  MCP tool is wired for these yet, see §8):
  `{"type":"syscalls_summary","total_calls":N,"unique_syscalls":N,"syscalls":[{"name":..,"count":N},..]}`,
  `{"type":"funcs_summary","total_calls":N,"unique_symbols":N,"symbols":[{"name":..,"count":N},..]}`
  (`name` is `module!symbol`), and
  `{"type":"correlate_summary","spans_opened":N,"syscalls_captured":N,"returns_captured":N}`
  (counts only, no per-name breakdown — unlike the other two). All three are
  omitted entirely when nothing happened, same rule as `mod`'s summaries.

**Shared output sink (`src/common/emit.h` — `struct anubee_sink`):** all file
output for `syscalls` and `funcs` is now routed through `anubee_sink_open` /
`anubee_sink_emit` / `anubee_sink_close` / `anubee_sink_report`. The sink owns the
`FILE*`, an 8 MB `_IOFBF` write buffer, the reused `jbuf`, the record count, the
JSONL/array framing, periodic flush, and the "wrote N records to PATH" report.
On any write/flush/close failure the first error is latched in `s->werr`;
`anubee_sink_report` prints `WARNING: write error on … output is incomplete` at
teardown if set (GA3).
`syscalls` is single-writer (drain thread only). `funcs` is multi-writer (drain
thread: lib/unlib; worker thread: call/return) — all `g_sink` access serialized by
`g_sink_lock`. SPAWN/PROC_EXIT/EXECVE/PROP structured records and unified MCP
ingest remain; see [BACKLOG.md](BACKLOG.md).

### 7.5 Coverage-health record (CR5)

Every degradation site in the tracer - a truncated stack snapshot, a blind CFI
stop, a ring/queue drop, an unknown ART build (Java naming off), a stack-depth
cap, the CR2 pre-arm window, a raw (undecoded) syscall - used to fail *silently*:
shorter or partial output with no signal that anything was missed. An analyst
reading a trace afterward can't tell "the app made no such call" from "the
tracer missed it"; absence of evidence quietly reads as evidence of absence.

`anubee_coverage_report` (`src/common/coverage.h` / `coverage.c`) closes that gap:
at teardown, **every engine** (`syscalls`, `funcs`, `correlate`, `mod`, and —
since SYM1 Phase 5b — `lib`/`dump` too) emits exactly **one** coverage-health
record on **two channels**:

- **stderr banner** (human): `[coverage] <engine>: ...` - a one-line summary of
  every degradation signal, or `full coverage - no truncation, drops, or blind
  spots` on a clean run.
- **sink JSON line** (machine/MCP): a `{"type":"coverage","engine":...}` record
  written to the `-o` file alongside the trace's other structured records (only
  emitted when `-o` is active). This is the machine channel the MCP server is
  expected to ingest (see §8) - a consumer can check this record instead of
  inferring coverage from absence.

A run with no degradation collapses to `{"type":"coverage","engine":"<engine>",
"clean":true}`. A degraded run reports only the fields that fired (zero/false
fields are omitted). A third shape — **exempt** — is for an engine with no
coverage surface at all; see below.

| field | meaning | syscalls | funcs | correlate |
|---|---|---|---|---|
| `snaps.total` / `snaps.truncated` | `--snapshot` stacks captured / truncated at the 32 KB capture window | yes | yes | no (no snapshot) |
| `cfi.walks` / `cfi.stops.<reason>` | CFI-unwind attempts / histogram of blind stop reasons (`no_fde`, `run_fail`, ...) | yes | yes | no |
| `drops.ring` / `drops.queue` | ring-buffer / worker-queue drops (subsumes the old `anubee_drops_report`) | yes | yes | ring only (no worker queue) |
| `managed_naming_off` | unknown ART build (no `art_buildid.c` table row) - Java naming disabled | yes | yes | no |
| `prearm_drops` | syscalls dropped in the CR2 pre-arm window before uprobes attach | yes | no | no |
| `depth_capped` | stack-depth clamp (`syscalls`) / span-stack overflow (`funcs`, `correlate`) | yes | yes | yes |
| `decode_partial` | raw syscall args only, no decode table match | no | no | no (Tier 5: full decode wired) |

On `--returns` runs the record also carries `"returns":{"spans":N,"captured":M}` -
`spans` = tracked function frames pushed (uretprobe-poppable), `captured` = return
records the uretprobe emitted. A gap (`captured < spans`) means that many spans
closed via the SP-reconcile backstop with no return record (thread exit mid-call,
missed return) and flips the record to degraded; equal counts stay clean. Omitted
on non-`--returns` runs.

**`lib` and `dump` are exempt** (SYM1 Phase 5b — previously this meant *no
record at all*, silently indistinguishable from "checked, found nothing";
now it's an explicit third record shape): `lib` has no drop map or snapshot
path, and `dump` is a single-shot read (no run-long coverage to accumulate).
`struct anubee_coverage` carries `exempt`/`exempt_reason` fields
(`common/coverage.h`); `anubee_coverage_report` renders them as a stderr banner
`[coverage] <engine>: not applicable (<reason>)` and, if `-o` is active, a
sink record `{"type":"coverage","engine":"<engine>","exempt":true,
"reason":"<reason>"}` — neither `clean` nor any degraded field, a genuinely
distinct shape from both other cases. `mod` has a minimal (not exempt)
variant: each analyzer (`proc-event`/`execve`/`prop-read`/`file-access`/
`massdelete-detect`/`accessibility-detect`/`fileless-detect`) reports its own `drops.ring`
count the same way, but has no snapshot/CFI/managed-naming/decode surface to
report — every other field always reads clean.

The rationale generalizes the older `anubee_drops_report` contract: **silence
never means "didn't check"** - every run states its own coverage explicitly,
whether clean or degraded, so a partial trace is never mistaken for a complete
one.

### 7.6 Drain progress (post-Ctrl-C post-processing)

Ctrl-C sets the stop flag and the ring poll loop exits, but the worker thread is
still draining `anubee_evq`. `anubee_evq_pop` returns 0 only when `used == 0 && done`,
so teardown's job is to set `done` and wait. Under `--snapshot` each queued
snapshot costs an `emit_cfi_backtrace` - a DWARF CFI unwind up to 64 frames plus
maps lookups and ART naming - so that wait can be minutes.

It used to be silent: every banner (coverage, summary, `wrote N stack snapshots`)
prints *after* the join, and the `[drops]` ticker is a poll-loop callback that has
already stopped. A run that looks hung invites a second Ctrl-C, which `_exit(130)`s
and discards the entire remaining queue.

`src/common/drain_progress.{c,h}` replaces the bare `pthread_join` in
`syscalls_teardown` / `funcs_teardown`:

```mermaid
sequenceDiagram
    participant U as User
    participant M as Main thread
    participant W as Worker thread
    participant Q as anubee_evq

    U->>M: Ctrl-C (1st)
    Note over M: runtime_sig_handler sets *stop=1
    M->>M: poll loop exits (no producers remain)
    M->>M: drain_progress_begin: freeze totals, set g_drain_active
    M->>Q: done = 1, cond_signal
    loop every 100ms until used == 0
        M->>Q: read used, popped (under q->m)
        M->>M: render (only past 300ms): sticky bar on tty, plain line off-tty
        W->>Q: pop record
        W->>W: symbolize + CFI unwind + write jsonl/.stacks
    end
    M->>W: pthread_join (<= one record)
    M->>M: clear bar, final line, clear g_drain_active
    M->>M: coverage record, summary, "wrote N snapshots"
```

Design points worth knowing:

- **The denominator is exact, not estimated.** By teardown the poll loop has
  exited, so no producer remains and `q->used` only falls. Holds under `trace`
  too: it joins every run-thread before any teardown, and tears down sequentially
  (so two engines' bars never interleave).
- **Percent is bytes, the label is records.** The expensive records are also the
  big ones (32KB snapshot vs ~150B syscall record), so bytes track real work and
  the ETA is trustworthy; a record-based bar would rocket to 90% then crawl. The
  two therefore advance at different rates by design.
- **No extra completion flag, no `pthread_tryjoin_np`.** `done` is set before the
  loop, so observing `used == 0` already implies the worker is exiting; the plain
  `pthread_join` that follows blocks for at most one record. Keeps the code
  portable to bionic.
- **The bar is a sticky line owned by `human_out`.** The worker still prints an
  event line per record during a non-`-q` drain, so all four printers clear the
  bar, print, and redraw under the one existing output lock. Inert when no bar is
  set, so ordinary output is byte-identical.
- **The 2nd-Ctrl-C warning is `write(2)`, not `fprintf`.** The signal can land on
  the worker while it holds stderr's `FILE` lock; stdio in a handler could
  deadlock the abort. Hence a static message with no formatted count.
- **`-q` does not suppress it.** `-q` governs per-event *stdout*; this is
  operational status on *stderr*.

### 7.7 Lab markers (internal `mod mark` helper)

`anubee mod mark <label> --file PATH` appends one JSON line to PATH (created 0644 if
missing) and exits:

```json
{"type":"lab_mark","ts_ns":123456789,"label":"grant-begin:a11y"}
```

- **Clock.** `ts_ns` is `CLOCK_MONOTONIC`, the same base as `bpf_ktime_get_ns`
  (and so every tracer record's `ts_ns`), so a mark lines up with tracer output
  with no conversion.
- **Quiet.** Userspace only, no BPF object, nothing written into any target.
- **Label convention** (written by `anubee mod lab detonate`, see §8.5): `launch`,
  `grant-begin:<kind>`, `grant-end:<kind>`, `stop`. The label is JSON-escaped and
  otherwise opaque.
- **Exit codes.** 0 written, 2 usage error (missing label/`--file`, or a label
  too long for one line), 1 open/write failure (message on stderr).

## 8. MCP server (`tools/anubee-mcp`, host-side Python)

- `trace_store.py` — two ingest paths. `load()` loads a `type:"syscall"` trace
  (JSON array or JSONL) into in-memory **DuckDB** via the explicit syscall column
  set (non-syscall records, no `id`, are dropped). `load_structured()` is the
  type-discriminated JSONL path (`funcs -J` / `correlate -o`): buckets records by
  `type` into `calls`/`returns`/`func_spans`/`span_syscalls` tables, a `coverage`
  table flattening `{"type":"coverage",...}` records (see §7) — one row per
  engine, sparse nested fields (`snaps`/`cfi`/`drops`/`returns`) flattened with
  zero/false defaults — and a `TraceStore._summaries` dict (not a DuckDB table)
  keyed by all nine mod-analyzer teardown `*_summary` types (see §6 and the
  note below), storing each parsed record as-is. **Known
  gap, not yet closed:** SYM1 Phase 5c added three more summary types
  (`syscalls_summary`/`funcs_summary`/`correlate_summary`, §7) that this
  hardcoded key list does not include — those records currently fall through
  ingest unrecognized by `_summaries` (same "retained but unhandled" outcome
  as any unknown `type`, not a crash, just not queryable via the `summaries`
  tool below yet). `load_structured()` also loads all 12 per-event mod-analyzer record
  types (`accessibility_detect`/`screencapture_detect`/`exfil_detect`/
  `massdelete_detect`/`fileless_detect`/`spawn`/`proc_exit`/`execve`/`prop`/
  `file_access`, plus `perm_change` -- which has no `pid`, being
  package-scoped -- and `binder_api`) into a `mod_events` table (`pid`/`type`/`ts_ns`/`comm`/`raw`),
  consumed by the `incidents` and `mod_events` tools below. `_SUMMARY_TYPES`
  now covers all 9 mod-analyzer teardown summary types (the original 5 plus
  `accessibility_detect_summary`/`exfil_detect_summary`/
  `fileless_detect_summary`/`screencapture_detect_summary`).
- `mod_findings.py` — stdlib-only (the lab harness runs it without the MCP
  server): the "what's new" view of an `anubee mod` run. Each record reduces
  to a `(section, key)`: binder `interface.method`, a probed path, the argv,
  `proto host`, a permission change, an accessibility call, a dexload stage
  -- with the package, `/data/app/~~…/` install dir, `/proc/<pid>`,
  `task/<tid>`, hex and 6+-digit numbers normalized out. A *noise profile*
  counts, per key, how many benign baseline apps showed it; a key seen in at
  least `min_apps` of them (default half, rounded up) is device noise.
  Snapshots (`perm_change` baseline), summaries, own-folder opens and `net`
  `close` records (a connection counts once, at its `open`) are not
  behaviour; record types it doesn't know are always shown. The view groups
  findings per section in first-appearance order with count, first-seen
  seconds and failed outcomes, counts what it hid, and carries degraded
  coverage so an empty section can't read as "checked, nothing there".

```mermaid
flowchart LR
    B["benign apps, traced<br/>like the samples"] -->|profile| P[(noise profile<br/>key -> #apps)]
    S["sample run JSONL"] --> K["record -> (section, key)<br/>normalized"]
    P --> F{"seen in >= min_apps<br/>benign apps?"}
    K --> F
    F -->|yes| H["hidden (counted)"]
    F -->|no| V["finding: count, first seen, errors"]
```

- `server.py` — FastMCP tools over the `load()` path: `overview`, `hot_loops`,
  `syscall_histogram`, `files`, `threads`, `sockets`, `errors`,
  `distinct_backtraces`, `query`, `get_event`, `search`, `wx_scan`, `diff_traces`,
  `mod_findings_view` / `mod_noise_profile` (see `mod_findings.py` below),
  plus on-device `list_libraries` (via `anubee lib`) / `dump_library` (via
  `anubee dump`). Over the `load_structured()` path: `coverage` (per-engine
  coverage-health rows — "was this trace clean"), `call_histogram` (call counts by
  module/symbol), `call_timing` (count/min/max/avg/p50/p95 of `returns.elapsed_ns`
  by module/symbol), `calls_where` (module/symbol/pid/tid-filtered raw calls),
  `spans`/`span_tree`/`span_syscalls` (call-tree structure and in-span syscalls
  over `func_spans`/`span_syscalls` — parent/child nesting, "what's under span N"),
  `span_timeline` (spans in allocation order with a per-span syscall count),
  `diff_calls` (the `diff_traces` analog for funcs data — new call-sites/in-span
  syscalls in a `compare` trace vs `baseline`), `summaries` (the ingested
  `*_summary` teardown records, optionally filtered by `kind`), and
  `incidents` (cross-analyzer chain correlator over `mod_events` — fuses
  ordered analyzer-type chains like `accessibility_detect` → `exfil_detect`
  on the same pid within a window into evidence-carrying incident records;
  rule chains are data, in `correlation_rules.json`, not hardcoded), and
  `mod_events` (drill-down over the raw per-event records themselves,
  filterable by `kind`/`pid` — the complement to `summaries`'s aggregated
  tallies).
- `device.py` — drives on-device `anubee` subcommands over adb (`ANUBEE_ADB`,
  `ANUBEE_BIN`, `ANUBEE_SHELL_PREFIX`, `ANUBEE_SERIAL`); `list_libraries` → `anubee lib`,
  `dump_library` → `anubee dump`.

**Long-term:** a single unified `anubee-mcp` that treats `anubee funcs` structured
output as a first-class trace source alongside syscalls. See [BACKLOG.md](BACKLOG.md).

### 8.1 Run view (`tools/mod-view/mod_findings.py report --html`)

One `anubee mod` run as one self-contained HTML page: what the sample did,
in order, with the lab's own actions told apart from it. The page model and
renderer are plain JavaScript in `tools/mod-view/` (`model.js`, `render.js`,
`view.css`, `templates.json`), tested with `node --test`; the Python CLI only
gathers the inputs and packs the page.

```sh
mod_findings.py report PROFILE.json RUN.jsonl --html OUT.html \
    [--marks MARKS] [--meta META.txt] [--badging BADGING.txt] [--apk APK]
```

```mermaid
flowchart LR
    R["run JSONL"] --> T["trim: drop what the<br/>profile hides, keep what<br/>the view still reads"]
    P[(noise profile)] --> T
    M["lab marks<br/>(anubee mod mark)"] --> B
    X["meta.txt / badging /<br/>APK entry list"] --> B
    T --> B["model.js buildView:<br/>steps, actors, wording,<br/>IOCs, limits"]
    B --> V["render.js renderView"]
    V --> H["one HTML file"]
    B --> D["Anubee Desktop Mod tab<br/>(same model.js)"]
```

- **Anubee Desktop.** Desktop loads `tools/mod-view/` directly from the
  configured/sibling `Anubee` repository folder into its **Mod** tab.
- **Embedding.** `render.js` and `view.css` also work inside a shadow root.
  `AnubeeModView.wireView(root, opts?)` finds each evidence panel through the
  button's own root, so it works in a document or a shadow root. `opts.copy(text)`
  (a Promise) replaces the page's clipboard for the Copy buttons ("Copied" on
  resolve, "Select and copy" on reject), and `opts.openLink(url)` takes clicks on
  `attack.mitre.org` links instead of letting them navigate. With no `opts` the
  standalone page behaves as before. In `view.css`, `:host` holds the actor
  alias tokens, the view-owned `--mv-font` family list, the body rules, and
  Desktop-scoped (`:host ...`) layout/density overrides (`13px` type, `6px`
  radii, flat hairline-bordered panels); colour tokens and the light/dark choice
  come from the host page by inheritance. `renderView` output does not change; a
  wrapper element, if wanted, belongs to the host.
- **Defanged network values.** Anything the sample produced that could become a
  live link when pasted elsewhere is shown defanged; only the ATT&CK links, the
  view's own wording, package names and file paths stay as they are.
  `AnubeeModView.defang(value)` handles a host, IP or URL: `http`/`https` become
  `hxxp`/`hxxps` (ftp, ftps, sftp, ws and wss keep their name and get `[://]`;
  other schemes such as `content://` or `file://` are not URLs here and stay
  as they are), the dot before the last label of a hostname is bracketed
  (`login.evil[.]com`) together with the dot before any earlier label that is
  itself a TLD (`www[.]google[.]com`, `mail.evil[.]co[.]uk`), an IPv4 address gets its last dot bracketed
  (`203.0.113[.]5:443`), IPv6 is left alone, and defanging twice changes nothing.
  The TLD list is the IANA snapshot `tools/mod-view/tlds.txt` (header line keeps
  its version and date); Node reads it next to `model.js`, the HTML report
  inlines it, and a host without a filesystem passes it as `input.tlds` (or calls
  `AnubeeModView.setTlds(text)`); with no list every dot of a hostname is
  bracketed. A Copy raw button whose clipboard write fails shows the raw value
  in its row for manual selection ("Select and copy"), then restores the
  defanged one.
  `defangUrls(text)` is the backstop: in any other sample-derived string
  (command line, path, property) a `scheme://` URL, a `www.` host and a bare IPv4
  address (octets 0-255, optional `:port`, last dot bracketed) are defanged in
  place, while other bare hostnames (`ping c2.example.com`, `run.sh`) stay as
  they are; and
  `buildView` applies it to every string it returns. Values from `net` records
  (the "talks to" endpoint, titles, glance lines, facts, Other hosts contacted,
  DNS names) are defanged where the model inserts them. An IOC entry is
  `[label, shown]`, or `[label, shown, raw]` when the shown value is defanged and
  so differs; the raw value is the only place the raw form survives. The IOC row's
  Copy button copies the shown (defanged) value and a second "Copy raw" button
  copies the raw one, through the same `opts.copy` path. `mod_findings.py`'s text
  report applies the same rules (`defang`, `defang_urls`); both suites read
  `tools/mod-view/testdata/defang-cases.json`.
- **Shared parsers, mod-run test, no-profile notice.** `AnubeeModView.parseMeta`
  and `parseBadging` read `meta.txt` and `aapt dump badging` text and return what
  Python's `parse_meta` / `parse_badging` return for the same text (BOM, malformed
  lines and duplicates included; the old `uses-permission:'X'` form is ignored by
  both); the synthetic fixtures and their expected JSON in `tools/mod-view/testdata/`
  pin both suites. `AnubeeModView.MOD_TYPES` lists the record types only mod
  analyzers emit, so a host can tell a mod run from other traces; `SHARED_TYPES`
  lists the types the mod emitters write that other engines emit too (`execve`, `spawn`). A
  missing profile, or one with neither keys nor baseline apps, makes `buildView`
  return `profileNotice` ("No noise profile: nothing is hidden, so ordinary
  Android activity is shown too.") and the page shows it in the warning style
  above the timeline; with a real profile the field is `null` and the page is
  unchanged.
- **Steps and actors.** Records group into steps (payload, persistence,
  suspected C2, accessibility abuse, file probes, permission changes...). A
  permission change inside a `grant-begin:<k>` … `grant-end:<k>` mark window
  (+2 s) is the lab's; one with no window around it is shown as
  unattributed, never credited to the sample. A run without marks therefore
  shows every permission change as unattributed; those steps are drawn in a
  neutral colour (key: "Not attributed"), not the sample's. Respawns pair each
  process exit with a new pid seen after it; exits back that count even when
  the profile hides them (ordinary apps get killed too). A pid a traced
  process forked (a `spawn` record's `child_pid`, such as a `sh -c` helper) is
  never a respawn, and its exit is not the app dying: it stays out of the
  persistence step's exits, signals and start time.
- **Failed attempts are told as failures.** An `execve` or `file_access`
  record with an `error` or a negative `result` is a failed attempt. When every
  attempt in a step failed, the card, the glance row and the headline say
  "Tried to run su" / "Tried to open ..." with the failure count and errno
  names; a step with some failures gives both counts.
- **Trace length and end row.** With a `stop` mark, the kicker's length and
  the end row ("Trace stopped") both run from the start to that mark. Without
  one, the end row reads "Last record", and the kicker uses meta's
  `started`/`stopped` labelled "(wall clock)", else the record span.
- **Words come from templates only.** Every sentence on the page is a
  `templates.json` string filled with record fields; nothing is generated.
  "C2" always carries "(suspected)"; "about every N s" needs four steady
  gaps; T1407 needs a connection opened within 120 s before the drop.
- **Limits of this run** are stated from rules over the records: no
  exfiltration shown (contents are not traced); commands from the suspected
  C2 can't be seen, with the bytes it sent back and no SMS access or command
  execution recorded (only with clean `net`/`binder-api`/`execve` coverage; an
  engine with any degraded record is not clean, and untracked flows make the
  byte total "at least"); who sent the kills; and degraded coverage.
- **Self-contained.** View code, styles and data are inlined; the page loads
  nothing, and its only outside links are ATT&CK technique pages. Embedded
  JSON escapes `</`, `<!--` and U+2028/U+2029.
- **Theming.** `view.css` uses Anubee Desktop's theme tokens (`--surface`,
  `--panel`, `--text`, `--accent`... with Desktop's dark and light values) and
  its font names (Inter, JetBrains Mono), referenced by name only, so the page
  falls back to system fonts when they are not installed. Setting
  `data-theme="dark"` or `"light"` on `<html>` selects the theme, exactly as in
  Desktop, so a Desktop tab sets it once; with no attribute the standalone page
  follows the system setting and defaults to dark. The sample, the lab and the
  network keep three separable colours taken from Desktop's palette; they mark
  dots and borders, while text stays in the theme's text colour so it keeps
  its contrast in both themes. Printing uses the light theme.
- **What is embedded.** Every record the profile does not hide, plus all
  `*_summary`, `coverage` and `perm_change` records, plus the hidden records
  the model still reads (connections and lookups for the payload and C2
  wording, process exits and execs, SMS binder calls, each pid's first record
  and every `spawn` record for respawns, the run's first and last record for
  its times), and the traced package, which the model prefers to inferring
  it. The whole
  run's hidden counts travel with it, and the profile is cut to the kept
  records' keys (and its baseline apps to their number), so the trimmed data builds the same view as the full run
  (a test checks this with Node). A saved payload copy's device path
  (`saved.file`) is dropped; its hash and size stay. Payload files are never
  embedded.
- **Optional inputs.** `--marks`: the run's `anubee mod mark` file; without the
  flag, a marks file next to the run is used when it exists, and stderr says
  so: `run.jsonl.marks` (the default name) first, else `run.marks`. `--meta`: the lab's `key=value` file
  (`family`, `sha256`, `device`, `started`, `stopped`; a family read from it
  is labelled "MalwareBazaar tag"; the device shows in the kicker). `--badging`: `aapt dump badging` output, for the
  footer's declared-but-not-granted list. `--apk`: entry names and sizes are
  read in memory with `zipfile` (never extracted), so a payload whose size
  matches a non-DEX APK entry can be said to come from inside the APK. An
  entry whose first bytes can't be read (encryption bit, unknown compression)
  stays listed with its DEX check unknown; a file that isn't a readable zip
  is skipped with a note on stderr, and the page is still written.
- **Hostile input.** Invalid UTF-8 in the run (raw-byte paths) and lone
  surrogates from `\ud800`-style escapes are replaced with U+FFFD when the
  records are read, so the page and the printed text/JSON findings never
  fail on them; a leading byte-order mark is ignored. The embedded JSON is
  ASCII-escaped. Any error reading an APK entry leaves its DEX check unknown,
  and an unknown check never backs the "inside the APK" wording.
- **Phone layout.** Below 900 px the page reads: At a glance, the
  timeline, then the indicators.
- **Missing inputs.** A profile, run, `--marks`, `--meta`, `--badging` or
  `--apk` path that doesn't exist is a one-line error on stderr and exit 2.
- The MCP tool `mod_findings_view` takes an optional `html_out` that writes
  the same page, with optional `marks`, `meta` and `badging` paths passed
  through and `package` embedded in the page.

---

## 8.5 `anubee mod lab` (host-side Python, `tools/detonate`)

`tools/detonate/anubee-cli.py` is a separate, computer-side entry point (Python 3.10+,
standard library only). It is not the phone binary: it drives the phone over
`adb`, runs one sample under `anubee mod triage`, brings the evidence back, puts
the phone back to a clean baseline and writes the §8.1 run view. Any command it
does not own (`anubee mod ...`, `anubee lib ...`) is forwarded to the phone's
`anubee` and its exit status returned. It adds no BPF and loads no uprobe, so the
detectability firewall is untouched: the tracer it starts is the stealthy
`triage` bundle.

Commands, all under `anubee mod lab`: `setup`, `check`, `detonate SAMPLE`, `report RUN_DIR`,
`clean [--discard]`, `relearn [PKG...]`, `batch` (reserved: prints that it
arrives in a later version, exit 2) and `SAMPLE [--family NAME] [--minutes N]
[--no-grant]`. The reserved words are matched before the sample is looked at, so
a file named `check` in the working directory is never taken for a sample (give
it a path, `./check`, if it really is one). An unknown or abbreviated option is a
usage error (exit 2). Any top-level word other than `detonate`, including
`check` and `setup`, is forwarded to the phone's `anubee`. A sample is a path to
an APK or an archive, or a 64-hex sha256 resolved to
`~/anubee-lab/samples/<sha256>.zip`.

### 8.5.1 One run

```mermaid
flowchart TD
    A[preflight: check] -->|fail| X3[exit 3]
    A --> B[load baseline, phone must match it, work dir must be empty]
    B -->|not clean or not ready| X4[exit 4]
    B --> C[prepare sample in a temp dir: unzip, aapt badging, re-sign if needed]
    C -->|refused| X2[exit 2]
    C --> D[before-snapshot, create run dir]
    D --> E[stream APK in with adb exec-in, pm install, learn the package]
    E --> F[start tracer detached: anubee mod triage -P pkg --no-launch]
    F --> G[mark launch, start the app]
    G --> H[watch, then grants each wrapped in marks, watch the rest]
    H --> I[mark stop, SIGINT the tracer, wait]
    I --> J[collect: run.jsonl, marks, console.log, payload tar stream, fakenet log slice]
    J -->|failed| Q[quarantine: stopped and disabled, run kept on the phone]
    J --> K[after-snapshot and diff, cleanup back to baseline, rm work dir]
    K --> L[verify against baseline]
    L --> M[build report.html and open it]
    Q --> X6[exit 6]
    L -->|not clean| X5[exit 5]
    M --> X0[exit 0, or 7 / 130 if the run errored or was interrupted]
```

- The sample is extracted only into a temporary directory on the computer,
  never run there, and streamed to the phone over `adb exec-in`. Payloads come
  back as a tar stream; each member is checked (no absolute paths, `..`, links or
  devices) and the file count must equal the phone's.
- The tracer is started from a small script written to the phone's work dir and
  detached (`setsid`), because `su` keeps adb attached until its child exits. Its
  pid is kept in a pidfile; stopping trusts that pid only when its `/proc` comm is
  `anubee`, and the check and the signal go in one phone command, so a stale pid
  is never signalled.
- Window: `--minutes` (default 4). The first `min(60 s, a quarter of the run)` is
  watched with no grants; then grants, then the rest. If a grant killed the app it
  is relaunched.
- Cleanup steps are idempotent and a Ctrl-C re-runs a step instead of skipping
  it. After the body returns, SIGINT/SIGTERM/SIGHUP are ignored until the phone is
  verified. Exit precedence when several apply: 6 > 5 > 7 > 130.

| Exit | Meaning |
|---|---|
| 0 | Collected, phone matches the baseline, report written |
| 2 | Usage error, or sample refused (missing, unsafe archive, not exactly one APK, cannot be signed) |
| 3 | Preflight failed |
| 4 | Phone not clean or not ready before the run, or the package is already installed |
| 5 | Phone not clean after cleanup (a stuck tracer, a late tracer, a leftover admin or package) |
| 6 | Collection failed: nothing deleted, the sample disabled (quarantine), run kept in the phone work dir |
| 7 | Run error during install or start; stopped, collected and cleaned |
| 130 | Interrupted; stopped, collected and cleaned |

### 8.5.2 Two network layers

```mermaid
flowchart LR
    subgraph Phone
        S[sample]
        J["jail: iptables + ip6tables<br/>drop on every interface except lo"]
        S --> J
    end
    subgraph Computer
        H["Wi-Fi with no uplink<br/>hotspot or router with no WAN cable"]
        F["fakenet<br/>DNS 5300, HTTP 8080, TLS 8443"]
        H --- F
    end
    J -->|"DNS and TCP on wlan: DNAT to the lab address"| H
    J -.->|"everything else: dropped"| D((dropped))
    H -. no route out .-> N((internet))
```

1. **No-uplink Wi-Fi.** The phone joins a network that has no route to the
   internet (the Windows hotspot sharing an unplugged connection, or a router with
   the WAN cable out). This layer alone covers the window before the jail is up,
   so it is proven rather than assumed, by the fatal `no uplink` check in
   `check` (setup runs `check` after the join). The proof is a test from the
   phone, not a setting: `lab-net.sh probe` opens root-only holes in the jail to
   two public addresses (`1.1.1.1` and `2606:4700:4700::1111`, ICMP and TCP 443,
   plus a nat exemption so the TCP probe is not redirected to fakenet), tries
   them, and closes the holes again, all under the jail lock. Any answer means
   the Wi-Fi reaches the internet: the check refuses and, in Windows mode, stops
   the hotspot. No clear verdict refuses too. The probe runs only after every
   other fatal check, the jail included, has passed, and before the leak probes.
   Windows settings prove nothing here: Windows can route hotspot clients out
   through any connection that has internet, whatever the hotspot shares from
   (seen on the lab laptop: sharing from an unplugged `Ethernet` still reached
   the internet through the laptop's Wi-Fi). Router mode also needs a typed `yes`
   at setup ("the router has no WAN/internet cable"), stored as
   `router_attested: true` plus `router_attested_at` in `lab.json`.
2. **Phone jail** (`phone/lab-net.sh`, installed under `/data/adb/anubee-lab`).
   Every DNS and TCP packet leaving on Wi-Fi is redirected (DNAT) to fakenet on
   the lab address; everything else, on every interface except loopback and for
   IPv6 too, is dropped. Allowed on Wi-Fi only: DHCP renew, the fakenet ports on
   the lab address, and ICMPv6 neighbour/router discovery and MLDv2 to link-local
   or `ff02::/16`, so ping cannot carry data out. FORWARD is dropped. It fails
   closed: on any other Wi-Fi network nothing leaves because the lab address is
   not there. `on`, `off` and `reapply` take a `mkdir` lock; `check` verifies the
   rules exist and come first.
3. **Watchdog** (`phone/lab-net-boot.sh`, installed as a root-manager
   `service.d` hook). Every 5 s it reapplies the jail unless the off-flag is set
   by `lab-net.sh off`. Setup starts it once on a running phone with
   `LAB_NET_NO_RESET=1`; the boot-time lock reset is for boot only.

`fakenet` (`anubee_host/fakenet.py`, started by preflight if it is not
listening) binds the lab address only. DNS answers every A query with the lab
address; HTTP and other plain TCP get a fixed reply; TLS is logged by server name
(ClientHello) and closed. It never opens an outbound connection, caps and
deadlines everything it reads, and writes JSONL (`~/anubee-lab/fakenet.jsonl`).
Each run keeps only the slice added during the run as `fakenet.jsonl`.

### 8.5.3 Preflight (`anubee mod lab check`)

Fails closed: an empty, unparseable or ambiguous answer counts as unsafe. A
detonation and `relearn` start with it; `setup` runs it after the Wi-Fi join;
`clean` never runs it (it must work on a phone the lab check would refuse).
`check` prints one
`[ok]`/`[FAIL]`/`[skip]` line per check and exits 0, or 1 when a required check
failed (2 on a bad `hotspot_mode`). The first failure of `adb` or `root` ends the run
with no further phone calls.

| Check | Passes when |
|---|---|
| `adb`, `root` | one device in state `device`; `su` gives uid 0 |
| `unlocked` | user 0 is running and unlocked |
| `sim` | every SIM slot is absent |
| `mobile_data` | no `mobile_data*` setting is on |
| `bluetooth` | `bluetooth_on` is off |
| `tethering`, `usb tethering` | no Wi-Fi or USB tethering, and `sys.usb.config` readable without rndis/ncm |
| `hotspot` | the lab address is up (started if not; skipped in router mode) |
| `fakenet` | listening on the lab address (started if not) |
| `wifi` | connected to the configured SSID with the supplicant COMPLETED |
| `uplink route` | the default route to a public address leaves by the lab Wi-Fi interface |
| `jail` | no off-flag, and `lab-net.sh check` passes (rules present, first in chain) |
| `no uplink` | (after every other fatal check) `lab-net.sh probe`: test traffic to two public addresses, let through root-only holes in the jail, gets no answer; router mode also needs the setup attestation. Internet found in Windows mode: the hotspot is stopped |
| `leak probe: fakenet` | a test TCP connection to a public address reaches fakenet |
| `leak probe: ping` | a ping to a public address is blocked |
| `anubee` | the phone binary is executable |

The two probes send traffic, so they run only after every other required check
passed; otherwise one `leak probe` line says it was not run.

### 8.5.4 Marks

Every automated phone action is wrapped in a lab mark (§7.7) written to
`run.jsonl.marks` next to the trace, on the tracer's clock: `launch` just before
the app is started, `grant-begin:<kind>` / `grant-end:<kind>` around each grant
in the order `overlay`, `storage`, `runtime`, `notif`, `a11y`, and `stop` right
before the tracer is interrupted. The run view uses them to tell what the lab did
from what the sample did (a permission change inside a grant window is credited
to the lab). Kinds: overlay (`appops SYSTEM_ALERT_WINDOW`), storage
(`MANAGE_EXTERNAL_STORAGE`), runtime (`pm grant` of the declared runtime
permissions), notif (notification listener), a11y (accessibility service).

### 8.5.5 Run dir

`~/anubee-lab/runs/<YYYYmmdd-HHMMSS>-<family>-<sha8>/`, mode 0700, files 0600:

| File | Content |
|---|---|
| `meta.txt` | `key=value`: family, package, sha256, started, stopped, device model, Android release, and flags (`resigned`, `interrupted`, `aborted`, `warn`) |
| `badging.txt` | `aapt dump badging` of the sample |
| `before.txt`, `after.txt`, `state-changes.diff` | phone-state snapshots (packages, device admins, accessibility, notification listeners, SMS and home roles, overlay apps) and their difference |
| `run.jsonl`, `run.jsonl.marks`, `console.log` | the trace, lab marks and tracer console |
| `payloads/` | saved dropped/in-memory payloads, each with its hash |
| `fakenet.jsonl` | what the sample sent to the fake internet during the run |
| `report.html` | the §8.1 run view |

A `clean` that recovers an uncollected run writes `<time>-recovered/` the same way.

Lab state (outside the repo): `~/anubee-lab/lab.json` (SSID, hotspot mode,
lab address, Wi-Fi interface, paths), `secrets/` (0700; hotspot password,
keystore password, optional MalwareBazaar key; never printed), `baseline-state.json`,
`noise-device.json`, `fakenet.jsonl`, `samples/`, `lab.keystore`. On the phone:
`/data/adb/anubee-lab/` (jail, config, off-flag, lock), the `service.d` hook, and
the work dir `/data/local/tmp/lab`.

### 8.5.6 Noise profile layers

The page hides what every ordinary app does. The profile is merged per report
from layers: the shipped base for the Android release
(`profiles/base-android-16.json`: framework keys seen in at least `min_apps` of
seven baseline apps and reviewed), plus the device layer
(`noise-device.json`, written by `relearn`), merged by union: a key is noise when it is common enough in any
layer, under that layer's own `min_apps`. A key that is vendor, app or device specific is
never put in a base profile. Last, the **never-hide** list
(`tools/mod-view/never-hide.json`, shared with the view model) is applied to every
profile: sections (`a11y`, `dexload`) and key prefixes (root and emulator
probes: `su`, `which su`, `getprop ro.`, framework and emulator property
prefixes, `/proc/` file reads) are always shown, however many apps made them. A
missing or unreadable device layer is a warning and the base alone is used.

### 8.5.7 Setup, relearn, clean

**`setup`** (interactive; safe to re-run):

1. Checks the host tools (including `keytool`); asks for the SSID and hotspot
   mode; in Windows mode finds the Windows python with `where.exe python` and
   asks you to confirm or type a path (`python_win`); in router mode asks for
   the no-WAN attestation; saves `lab.json`. All of this happens before the
   phone is touched. The host follows the mode chosen here, so switching between
   router and windows needs no hand edit. The no-uplink proof comes later, in the
   `check` after the join.
2. Creates `/data/adb/anubee-lab` (0700), pushes the phone `anubee`, the jail
   scripts, `lab.conf` and the boot hook, and starts the watchdog if none runs.
3. Clears the off-flag and turns the jail on, verifying it. **It will not join
   Wi-Fi without a verified jail.**
4. First time: asks you to type `yes` that no sample has been installed, and
   stores the clean-phone baseline. Later: refuses to continue if the phone differs
   from the baseline.
5. Starts the hotspot, takes the hotspot password from the stored secret, the
   starter output, or a hidden prompt, stores it (0600), and joins.
6. Runs the preflight; lists any root-manager or hooking apps on the phone that
   a sample could look for and asks to continue; optionally stores a keystore
   password (for re-signing) and a MalwareBazaar key; creates the lab keystore
   once if it is missing (`keytool -genkeypair`, alias `lab`, RSA 2048, the
   stored keystore password or the lab default passed through the environment,
   never argv, file 0600); offers `relearn`. An unclear reply to the check for
   a running watchdog is warned about, and no second one is started.

**`relearn [PKG...]`** requires a passing preflight, a baseline and a clean phone.
It traces up to four preinstalled launcher apps (or the packages you name; apps
that look like settings, dialer, contacts, messaging or launcher are skipped) for
90 seconds each under `triage`, then writes `noise-device.json`. Exit 5 if the
phone differs from the baseline afterwards.

**`clean [--discard]`** brings the phone back to the baseline:

1. Verifies the jail and removes any leftover credential file.
2. Stops a running tracer. If it cannot be stopped it quarantines added
   packages and exits 6, deleting nothing.
3. If a run is on the phone: recovers it into `<time>-recovered/` first; if that
   fails the sample is disabled, the run stays, and the exit is 6. `--discard`
   deletes the uncollected run without collecting it (and says so).
4. Removes added packages, accessibility and notification-listener entries and
   other state back to the baseline, then the work dir.
5. **Device-admin recovery.** A sample that became a device admin cannot be
   uninstalled. `clean` tries `dpm remove-active-admin`; for an admin that
   refuses it, the root route edits `/data/system/device_policies.xml` (the file
   is converted with `abx2xml`/`xml2abx` when it is in the binary format, otherwise
   the edit is refused), restores its context, and needs a **reboot**. `clean` offers
   to reboot, waits for boot, re-checks the jail, then uninstalls. If you decline
   it says to reboot and run `clean` again.
6. Verifies against the baseline. Exit 0 clean; 5 not clean (or the state is
   unknown after an error); 6 a run could not be collected; 1 cannot start (no
   baseline, phone not reachable).

### 8.5.8 Safety rules

- **Fails closed.** Anything unclear is refusal. No phone action before a
  passing preflight; the leak probes only after every other required check.
- **No join without the jail.** Setup and clean verify the jail first; the jail
  covers every interface except loopback, v4 and v6, and is reapplied by the
  watchdog every 5 s. Refused with a SIM, mobile data, Bluetooth or tethering on.
- **Sample handling.** Encrypted at rest (archive password `infected`),
  extracted only into a temp directory, size/member/symlink limits, never run on
  the computer; an already-installed package is never replaced.
- **Evidence comes out through `su`.** The work dir is root-only, so run.jsonl,
  its marks and console.log are streamed with `su -c cat` over `adb exec-out`
  (a plain `adb pull` runs as shell and cannot read them). The exit status must
  be 0 and the byte count must equal the phone's own `wc -c`; an unclear reply
  counts as a failed collection.
- **The phone snapshot** covers third-party packages, device admins,
  accessibility services, notification listeners, the default SMS and home
  roles, and overlay-permission apps. It does not cover every setting
  (install-unknown-apps, saved Wi-Fi, private DNS). An empty package list is
  believed only when the full package list answers; otherwise the state is
  unknown and the phone is never reported clean.
- **A different Android release.** If the phone's release differs from the base
  noise profile's, the run records `warn=` in `meta.txt` and prints a warning:
  the system's own calls may show up as findings.
- **Dropped payloads** are kept unencrypted (0600, in a 0700 run dir) on the
  computer; keep the runs directory on an encrypted volume.
- **Collect before delete.** The work dir is removed only after a verified
  collection; on failure the sample is stopped and disabled and the evidence stays.
- **Stop always runs** for a launched tracer, and the phone is verified against
  the baseline last; an unverified phone is exit 5.
- **Secrets** are stored 0600 in a 0700 directory, refused through symlinks, and
  never printed.
- **Known residual risk.** `AF_PACKET` sockets (root) bypass netfilter; the jail
  assumes the sample does not have root.

## 9. Detectability analysis

- **Combining engines into one on-disk binary does not increase detectability of
  the stealthy path.** The binary lives at `/data/local/tmp`, not in the target's
  address space.
- Detectability is **per-mechanism, not per-binary**: `syscalls` (kprobe) is
  invisible to in-process RASP (no `TracerPid`, no target-memory modification,
  kernel-side filtering); `funcs` and `correlate` (uprobe) write a `BRK` into the
  target's executable pages and are detectable by prologue/code-integrity checks.
- **`trace` is loud — it deliberately runs both mechanisms at once.** Because it
  loads the `funcs` uprobe alongside the `syscalls` kprobe, the `BRK` is present, so
  its syscall stream is no longer stealthy. Use `trace` only when you want both
  layers in one run and the target is not RASP-sensitive; use bare `syscalls` for a
  clean (uprobe-free) syscall trace.
- **`correlate` is a loud engine by construction.** Its single BPF object carries
  the entry uprobe, so the whole engine is on the detectable side; the quiet
  engines never load it. Its default SP-based span close writes nothing extra to
  the target (only the entry `BRK`); a future `--returns` mode would add a
  uretprobe trampoline on the stack — a *second* detection surface — which is why
  it stays opt-in.
- **The real risk is running the loud (uprobe) engine alongside the quiet (kprobe)
  one.** A RASP that spots the `BRK` knows it is being analyzed and can change
  behavior — poisoning the syscall engine's highest-value use (clean-vs-rooted
  diffing). Hence the subcommand split and the "load only one engine's BPF object"
  rule.
- Secondary tells: both engines need eBPF load privileges (often SELinux
  permissive); a single binary has a distinct on-disk fingerprint/size/process
  name (trivially mitigated by renaming).
- **The "quiet object carries no uprobe" half of the firewall is enforced at build
  time**, not just held by convention. `scripts/check-firewall.sh` (`make
  check-firewall`, run in CI after the cross-build) reads the loudness table
  compiled by `tools/capdump.c` from `src/common/capabilities.c` and runs two
  checks: Check A disassembles each `.bpf.o` with `llvm-objdump` and asserts quiet
  objects have zero prefix-anchored `uprobe`/`uretprobe` program sections while
  loud objects have at least one (bidirectional; prefix-anchoring avoids
  false-positiving the genuinely-quiet `SEC("kprobe/uprobe_mmap")` section); Check B
  scans engine object files with `llvm-nm` and asserts `bpf_program__attach_uprobe`
  is referenced only by loud-owned objects. `scripts/check-firewall.sh --selftest`
  injects a uprobe section and an attach reference into throwaway copies and
  confirms the gate flags both, proving it isn't a vacuous pass.

---

## 10. Limitations

- arm64 / ELF64 only, no x86 targets. `syscalls` has a best-effort exception
  for 32-bit/AArch32 app code.
- Rooted device required. Needs eBPF + BTF and (usually) SELinux permissive.
- `syscalls` attribution is an "issued by" heuristic, not full-stack
  presence, with a few known blind spots: vDSO calls, and a brief pre-arm
  window right after a library maps.
- `funcs` and `correlate` write into the target and are detectable by
  design. `dump`'s trigger modes and module-selection flags have some sharp
  edges around already-running processes and APK-embedded libraries.
- Trace coverage isn't always complete. Known gaps include snapshot
  truncation, an unrecognized ART build, and blind CFI-unwind stops.

---

## 11. Future work

Deferred architecture work, the `src/common/` consolidation roadmap, and known
tech debt now live in [BACKLOG.md](BACKLOG.md).
