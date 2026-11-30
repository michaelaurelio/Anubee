"""One detonation: install one sample on the lab phone, trace it, collect, clean, verify, report.
Every phone action goes through Adb; every host action through an injectable seam
(clock, tool runner, page opener, preflight). The sample is never run on the computer."""
import importlib.util
import io
import json
import os
import platform
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from . import phonestate, profiles, sample as sample_mod
from .adb import phone_cmd, sh_quote
from .preflight import check_main

PKG_RE = sample_mod.PKG_RE
_ACT_RE = re.compile(r"^[A-Za-z0-9_.$]+/[A-Za-z0-9_.$]+$")
_PERM_RE = re.compile(r"android\.permission\.[A-Z_]+")
_FAMILY_RE = re.compile(r"[^a-z0-9-]+")
GRANT_ORDER = ("overlay", "storage", "runtime", "notif", "a11y")
PRE_GRANT_MAX = 60          # seconds to watch the sample before the grants
START_TRIES = 30
STOP_TRIES = 60
START_JOIN = 2             # seconds to give the detached start before polling
JOIN_TIMEOUT = 30          # finalize waits this long for a slow start thread
HERE = Path(__file__).resolve().parent
MOD_FINDINGS = HERE.parents[1] / "mod-view" / "mod_findings.py"


class DetonateFailed(Exception):
    def __init__(self, code, msg, run_dir=None):
        super().__init__(msg)
        self.code, self.run_dir = code, run_dir


class SystemClock:
    def now(self):
        return datetime.now()

    def sleep(self, s):
        time.sleep(s)


def open_page(path):
    """Show the report: explorer.exe under WSL, else xdg-open. Never fatal."""
    try:
        if "microsoft" in platform.release().lower():
            win = subprocess.run(["wslpath", "-w", str(path)], stdout=subprocess.PIPE, text=True, timeout=10).stdout.strip()
            subprocess.run(["explorer.exe", win], timeout=30)
        else:
            subprocess.run(["xdg-open", str(path)], timeout=30)
    except Exception as e:  # noqa: BLE001
        print(f"detonate: could not open the report ({e}); it is at {path}", file=sys.stderr)


def _load_findings():
    spec = importlib.util.spec_from_file_location("mod_findings", MOD_FINDINGS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def extract_tar(tar_path, dest: Path) -> int:
    """Extract a tar stream into dest: no absolute paths, '..', links or devices. Returns file count."""
    dest.mkdir(parents=True, exist_ok=True)
    n = 0
    with tarfile.open(tar_path) as t:
        members = t.getmembers()
        for m in members:
            name = m.name[2:] if m.name.startswith("./") else m.name
            if name not in ("", ".") and not sample_mod.safe_member(name):
                raise ValueError(f"unsafe tar member {m.name!r}")
            if not (m.isfile() or m.isdir()):
                raise ValueError(f"tar member {m.name!r} is not a plain file or directory")
        for m in members:
            if hasattr(tarfile, "data_filter"):
                t.extract(m, dest, filter="data")
            else:
                t.extract(m, dest)
            n += m.isfile()
    for dp, dns, fns in os.walk(dest):          # evidence stays private to this user
        os.chmod(dp, 0o700)
        for fn in fns:
            os.chmod(os.path.join(dp, fn), 0o600)
    return n


class _Meta:
    def __init__(self, path):
        self.path, self.d = path, {}

    def set(self, k, v):
        self.d[k] = " ".join(str(v).split())
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text("".join(f"{a}={b}\n" for a, b in self.d.items()))
        os.replace(tmp, self.path)


def _step(fn):
    """Run a cleanup step; a Ctrl-C re-runs it (steps are idempotent) instead of skipping it."""
    for _ in range(20):
        try:
            return fn()
        except KeyboardInterrupt:
            print("finishing cleanup", file=sys.stderr)
    return fn()


def stop_tracer(adb, cfg, clock) -> bool:
    """Interrupt the tracer and wait for it. The pidfile is trusted only if that pid's /proc comm is anubee,
    checked and signalled in one phone command (a stale pid is never signalled and gets no stop mark).
    Without a valid pidfile the pidof check alone decides. True = stuck: anything but a clear 'none'."""
    q = sh_quote
    pidfile = q(cfg.dev_dir + "/anubee.pid")
    mark = phone_cmd(["mod", "mark", "stop", "--file", f"{cfg.dev_dir}/run.jsonl.marks"], anubee=cfg.anubee_path)
    sent = adb.su(f'p=$(cat {pidfile} 2>/dev/null); if [ -n "$p" ] && [ "$(cat /proc/$p/comm 2>/dev/null)" = anubee ]; '
                  f'then {mark}; kill -INT "$p"; echo y; else echo n; fi').strip()
    if sent == "y":
        for _ in range(STOP_TRIES):
            if adb.su(f"kill -0 $(cat {pidfile}) 2>/dev/null && echo y || echo n").strip() == "n":
                break
            clock.sleep(1)
    return adb.su("pidof anubee || echo none").strip() != "none"


def fetch_root_file(adb, path, dest: Path, warnings) -> bool:
    """Copy one file out of the root-only work dir: the dir is root 0700 and adbd runs as shell, so a plain
    `adb pull` cannot read it; stream it through `su -c cat` instead. The exit status must be 0 and the byte
    count must equal the phone's own `wc -c` (an unclear reply fails closed). A failed fetch leaves no file."""
    q = sh_quote
    ok = False
    try:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as sink:
            rc = adb.exec_out("su -c " + q("cat " + q(path)), sink)
        if rc == 0:
            want = adb.su(f"wc -c < {q(path)}").strip()
            if not want.isdigit():
                warnings.append(f"size of {path} on the phone unreadable: {want[:60]!r}")
            elif int(want) != os.path.getsize(dest):
                warnings.append(f"{path}: {want} bytes on the phone, {os.path.getsize(dest)} arrived")
            else:
                ok = True
    finally:
        if not ok and os.path.exists(dest):
            os.unlink(dest)
    return ok


def collect_run(adb, cfg, run_dir, tmp, warnings, say, need) -> bool:
    """Pull run.jsonl, marks, console.log and the payload tar into run_dir. Tri-state replies fail closed;
    the tar goes through extract_tar's filter and its file count must match the phone's."""
    q, dev = sh_quote, cfg.dev_dir
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(run_dir, 0o700)
    ok = True
    for name in ("run.jsonl", "run.jsonl.marks", "console.log"):
        got = fetch_root_file(adb, f"{dev}/{name}", run_dir / name, warnings)
        if not got and name in need:
            warnings.append(f"could not fetch {name}")
            ok = False
    pdir = f"{dev}/run.jsonl.payloads"
    present = adb.su(f"test -d {q(pdir)} && echo y || echo n").strip()
    if present == "y":
        spool = Path(tmp) / "payloads.tar"
        with open(spool, "wb") as sink:
            rc = adb.exec_out("su -c " + q(f"tar -C {q(pdir)} -cf - ."), sink)
        if rc != 0:
            warnings.append(f"payload tar stream failed (status {rc})")
            return False
        try:
            n = extract_tar(spool, run_dir / "payloads")
        except (tarfile.TarError, ValueError, OSError) as e:
            warnings.append(f"payload tar rejected: {e}")
            return False
        want = adb.su(f"find {q(pdir)} -type f | wc -l").strip()
        if not want.isdigit():
            warnings.append(f"payload count on the phone unreadable: {want!r}")
            ok = False
        elif int(want) != n:
            warnings.append(f"payloads: {want} on the phone, {n} arrived")
            ok = False
        say(f"payloads: {n} file(s)")
    elif present != "n":
        warnings.append(f"could not tell whether payloads exist: {present!r}")
        return False
    return ok


def remove_work_dir(adb, cfg, warnings, tracer_launched=True) -> bool:
    """rm -rf the phone work dir, only while the phone reports 'device'. True = a tracer came up late
    (it was interrupted again) so the caller must not call the phone clean."""
    if adb.state() != "device":
        warnings.append("phone not reachable: work dir not removed")
        return False
    _step(lambda: adb.su(f"rm -rf {sh_quote(cfg.dev_dir)}"))
    if not tracer_launched:
        return False
    try:        # its own try: a failed re-check must not read as "no late tracer"
        if adb.su("pidof anubee || echo none").strip() != "none":
            adb.su("kill -INT $(pidof anubee)")
            return True
    except Exception as e:  # noqa: BLE001
        warnings.append(f"could not re-check for a late tracer ({type(e).__name__}): treating the phone as not clean")
        return True
    return False


EXIT_RUN_ERROR = 7
EXIT_INTERRUPTED = 130


def detonate(sample, cfg, adb, host, minutes=4, grant=True, *, family="unknown", clock=None,
             runner=subprocess.run, opener=open_page, check=check_main, samples_dir=None,
             password="infected", ks_pass="anubeelab") -> Path:
    """Run one sample. Returns the run dir on success; raises DetonateFailed(code, msg, run_dir):
    2 sample refused, 3 preflight, 4 phone dirty/not ready, 5 not clean after cleanup,
    6 collect failed, 7 run error, 130 interrupted (precedence 6 > 5 > 7 > 130)."""
    ctx = {"run_dir": None}
    try:
        return _detonate(sample, cfg, adb, host, minutes, grant, family, clock or SystemClock(), runner, opener,
                         check, samples_dir, password, ks_pass, ctx)
    except DetonateFailed:
        raise
    except Exception as e:  # noqa: BLE001
        raise DetonateFailed(EXIT_RUN_ERROR, f"run error: {type(e).__name__}: {e}", ctx["run_dir"]) from e


def _detonate(sample, cfg, adb, host, minutes, grant, family, clock, runner, opener, check, samples_dir,
              password, ks_pass, ctx) -> Path:
    dev = cfg.dev_dir
    q = sh_quote
    say = lambda m: print(f"[detonate] {m}", flush=True)  # noqa: E731
    pidfile = q(dev + "/anubee.pid")

    # 1-2. refuse before touching anything
    if check(adb, cfg, host) != 0:
        raise DetonateFailed(3, "preflight failed: the lab is not isolated")
    try:
        baseline = phonestate.load_baseline(cfg.profile_dir)
    except ValueError as e:
        raise DetonateFailed(4, f"{e}: run anubee detonate setup first")
    if baseline is None:
        raise DetonateFailed(4, "no clean-phone baseline: run anubee detonate setup first")
    clean, issues = phonestate.is_clean(adb, baseline)
    if not clean:
        raise DetonateFailed(4, "the phone is not clean (" + "; ".join(issues) + "): run anubee detonate clean")
    left = adb.su(f"test -e {q(dev + '/run.jsonl')} && echo y || echo n").strip()
    if left != "n":
        raise DetonateFailed(4, f"{dev} on the phone " + ("still holds an earlier run: collect or remove it first"
                                                         if left == "y" else "could not be checked (no clear answer)"))

    with tempfile.TemporaryDirectory(prefix="anubee-detonate-") as tmpd:
        tmp = Path(tmpd)
        # 3. prepare (host only; the sample is extracted into tmp and nowhere else)
        print("[detonate] preparing sample...", flush=True)
        try:
            prep = sample_mod.prepare(sample, tmp, password, runner=runner, samples_dir=samples_dir,
                                      keystore=cfg.keystore, ks_pass=ks_pass)
        except sample_mod.SampleError as e:
            raise DetonateFailed(2, f"sample refused: {e}")
        # 4. before
        print("[detonate] snapshotting phone state and installing...", flush=True)
        before = phonestate.snapshot(adb)
        if prep.pkg and f"package:{prep.pkg}" in before["packages"]:
            raise DetonateFailed(4, f"{prep.pkg} is already on the phone: refusing to replace it")
        fam = _FAMILY_RE.sub("-", family.lower()).strip("-") or "unknown"
        run_dir = Path(cfg.runs_dir) / f"{clock.now():%Y%m%d-%H%M%S}-{fam}-{prep.sha256[:8]}"
        run_dir.mkdir(parents=True, mode=0o700)
        os.chmod(run_dir, 0o700)
        ctx["run_dir"] = run_dir
        meta = _Meta(run_dir / "meta.txt")
        meta.set("family", fam)
        meta.set("package", prep.pkg or "")
        meta.set("sha256", prep.sha256)
        meta.set("started", clock.now().isoformat(timespec="seconds"))
        meta.set("device", adb.shell("getprop ro.product.model").strip())
        release = adb.shell("getprop ro.build.version.release").strip()
        meta.set("android", release)
        try:
            base_android = str(json.loads(profiles.BASE_PROFILE.read_text()).get("android", "")).strip()
        except (OSError, ValueError, AttributeError):
            base_android = ""
        android_warn = None
        if base_android and release != base_android:
            android_warn = (f"the phone runs Android {release or 'unknown'} but the base noise profile is for "
                            f"Android {base_android}: the run view may show the system's own calls as findings")
            print(f"[detonate] warning: {android_warn}", file=sys.stderr)
        if prep.resigned:
            meta.set("resigned", "yes")
        (run_dir / "badging.txt").write_text(prep.badging)
        (run_dir / "before.txt").write_text(phonestate.format_snapshot(before))
        try:
            fn_offset = os.path.getsize(cfg.fakenet_log)
        except OSError:
            fn_offset = 0

        st = {"pkg": None, "attempted": False, "tracer_launched": False, "started": False, "stuck": False,
              "phase": "install", "signalled": None, "aborted": [], "thread": None, "start_error": None,
              "late": False, "warns": []}
        if android_warn:
            st["warns"].append(android_warn)
            meta.set("warn", "; ".join(st["warns"]))
        marks_path = f"{dev}/run.jsonl.marks"

        def mark(label):
            adb.su(phone_cmd(["mod", "mark", label, "--file", marks_path], anubee=cfg.anubee_path))

        def launch():
            pkg = st["pkg"]
            out = adb.shell("cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "
                            f"{q(pkg)} | tail -1").strip().splitlines()
            act = out[-1].strip() if out else ""
            mark("launch")
            if _ACT_RE.match(act):
                adb.shell(f"am start -n {q(act)}")
            else:
                adb.su(f"am broadcast -a android.intent.action.BOOT_COMPLETED -p {q(pkg)}")

        def do_grants():
            pkg = st["pkg"]
            lines = adb.shell(f"dumpsys package {q(pkg)}").splitlines()

            def component(marker):
                for i, l in enumerate(lines):
                    if marker in l and i + 1 < len(lines):
                        m = re.search(re.escape(pkg) + r"/[A-Za-z0-9_.$]+", lines[i + 1])
                        if m:
                            return m.group(0)
                return None
            for kind in GRANT_ORDER:
                mark(f"grant-begin:{kind}")
                if kind == "overlay":
                    adb.shell(f"appops set {q(pkg)} SYSTEM_ALERT_WINDOW allow")
                elif kind == "storage":
                    adb.shell(f"appops set {q(pkg)} MANAGE_EXTERNAL_STORAGE allow")
                elif kind == "runtime":
                    perms, on = [], False
                    for l in lines:
                        if "runtime permissions:" in l:
                            on = True
                            continue
                        if on and not l.strip():
                            break
                        if on:
                            perms += _PERM_RE.findall(l)
                    for perm in sorted(set(perms)):
                        adb.shell(f"pm grant {q(pkg)} {q(perm)}")
                elif kind == "notif":
                    c = component("android.service.notification.NotificationListenerService:")
                    if c:
                        adb.shell(f"cmd notification allow_listener {q(c)}")
                elif kind == "a11y":
                    c = component("android.accessibilityservice.AccessibilityService:")
                    if c:
                        adb.shell(f"settings put secure enabled_accessibility_services {q(c)}")
                        adb.shell("settings put secure accessibility_enabled 1")
                mark(f"grant-end:{kind}")
            clock.sleep(2)
            if not adb.shell(f"pidof {q(pkg)}").strip():     # a storage grant kills the app
                say("relaunching (a permission change had killed it)")
                launch()

        def body():
            # 5. stream install
            st["attempted"] = True
            adb.su(f"mkdir -p {q(dev)} && chmod 700 {q(dev)}")
            with open(prep.apk, "rb") as f:
                rc = adb.exec_in("su -c " + q(f"cat > {q(dev + '/s.apk')}"), f)
            if rc != 0:
                raise RuntimeError(f"streaming the sample to the phone failed: {getattr(adb, 'last_error', '')}")
            out = adb.su(f"pm install {q(dev + '/s.apk')}")
            adb.su(f"rm -f {q(dev + '/s.apk')}")
            if "Success" not in out:
                raise RuntimeError("pm install failed: " + " ".join(out.split())[:200])
            added = [p[8:] for p in phonestate.snapshot(adb)["packages"] if p not in before["packages"]]
            added = [p for p in added if PKG_RE.match(p)]
            if prep.pkg and prep.pkg in added:
                st["pkg"] = prep.pkg
            elif len(added) == 1:
                st["pkg"] = added[0]
                if prep.pkg:
                    st["warns"].append(f"aapt said {prep.pkg} but {added[0]} was installed; using the installed one")
                    meta.set("warn", "; ".join(st["warns"]))
            else:
                raise RuntimeError(f"cannot tell which package was installed ({len(added)} new)")
            pkg = st["pkg"]
            meta.set("package", pkg)
            say(f"installed {pkg} (sha256 {prep.sha256[:12]})")
            adb.shell(f"am force-stop {q(pkg)}")
            # 6. start the tracer detached
            st["phase"] = "start"
            go = (f"#!/system/bin/sh\necho $$ > {pidfile}\n"
                  f"exec {q(cfg.anubee_path)} mod triage -P {q(pkg)} --no-launch -o {q(dev + '/run.jsonl')}"
                  f" > {q(dev + '/console.log')} 2>&1 < /dev/null\n").encode()
            if adb.exec_in("su -c " + q(f"cat > {q(dev + '/go.sh')}"), io.BytesIO(go)) != 0:
                raise RuntimeError("could not write go.sh on the phone")
            st["tracer_launched"] = True          # from here the stop path always runs
            # su keeps adb attached until its child exits, so the start runs in a thread
            def start_tracer():
                try:
                    adb.su(f"cd {q(dev)} && setsid sh {q(dev + '/go.sh')} > /dev/null 2>&1 < /dev/null &")
                except Exception as e:  # noqa: BLE001
                    st["start_error"] = f"{type(e).__name__}: {e}"
            t = st["thread"] = threading.Thread(target=start_tracer, daemon=True)
            t.start()
            t.join(START_JOIN)
            for _ in range(START_TRIES):
                if adb.su(f"grep -qs 'stealthy: net' {q(dev + '/console.log')} && echo y || echo n").strip() == "y":
                    break
                clock.sleep(1)
            if adb.su(f"kill -0 $(cat {pidfile}) 2>/dev/null && echo y || echo n").strip() != "y":
                raise RuntimeError("anubee did not start on the phone: " +
                                   " ".join(adb.su(f"tail -n 5 {q(dev + '/console.log')}").split())[:300])
            st["started"] = True
            clock.sleep(2)
            # 7-10. launch, wait, grants, wait
            st["phase"] = "trace"
            launch()
            total = max(0, int(minutes * 60))
            pre = min(PRE_GRANT_MAX, total // 4)
            say(f"tracing for {minutes} min")
            clock.sleep(pre)
            if grant:
                do_grants()
            clock.sleep(max(0, total - pre))

        def on_signal(sig, frame):
            if st["signalled"] is not None:
                return                       # already stopping: a second signal must not escape
            st["signalled"] = sig
            raise KeyboardInterrupt
        sigs = [signal.SIGINT, signal.SIGTERM] + ([signal.SIGHUP] if hasattr(signal, "SIGHUP") else [])
        old = {}
        for sg in sigs:
            try:
                old[sg] = signal.signal(sg, on_signal)
            except (ValueError, OSError):
                pass
        warnings = []
        try:
            error, interrupted = None, False
            try:
                body()
            except KeyboardInterrupt:
                interrupted = True
            except Exception as e:  # noqa: BLE001
                error = e

            # From here on nothing the user types may skip stop, collect, cleanup or verify.
            for sg in old:
                try:
                    signal.signal(sg, signal.SIG_IGN)
                except (ValueError, OSError):
                    pass

            def mset(k, v):
                try:
                    meta.set(k, v)
                except OSError as e:
                    warnings.append(f"could not write meta {k}: {e}")

            def add_warn(msg):
                st["warns"].append(msg)
                mset("warn", "; ".join(st["warns"]))

            def add_abort(x):
                if x not in st["aborted"]:
                    st["aborted"].append(x)
                mset("aborted", ",".join(st["aborted"]))
            if interrupted or error:
                say("stopping early: " + ("interrupted" if interrupted else f"{error}"))
            if interrupted:
                mset("interrupted", "yes")
            if error is not None:
                add_abort(st["phase"])

            def stop():
                st["stuck"] = stop_tracer(adb, cfg, clock)

            if st["thread"] is not None:
                st["thread"].join(JOIN_TIMEOUT)
            if st["start_error"]:
                add_warn(f"start thread: {st['start_error']}")
            if st["tracer_launched"]:
                try:
                    _step(stop)
                except Exception as e:  # noqa: BLE001
                    st["stuck"] = True
                    warnings.append(f"stop failed: {e}")
                if st["started"]:
                    mset("stopped", clock.now().isoformat(timespec="seconds"))

            def collect():
                if not st["tracer_launched"]:
                    return True                       # nothing was ever traced: nothing to lose
                if st["stuck"]:
                    warnings.append("anubee may still be running after SIGINT: nothing collected or deleted")
                    return False
                ok = collect_run(adb, cfg, run_dir, tmp, warnings, say,
                                 ["run.jsonl", "run.jsonl.marks"] if st["started"] else [])
                try:
                    with open(cfg.fakenet_log, "rb") as f:
                        off = fn_offset if os.fstat(f.fileno()).st_size >= fn_offset else 0
                        f.seek(off)
                        (run_dir / "fakenet.jsonl").write_bytes(f.read())
                except OSError:
                    (run_dir / "fakenet.jsonl").write_bytes(b"")
                return ok

            try:
                collected = bool(_step(collect))
            except Exception as e:  # noqa: BLE001
                warnings.append(f"collect failed: {e}")
                collected = False
            if not collected:
                add_abort("collect")
            if prep.pkg and st["pkg"] is None and PKG_RE.match(prep.pkg):
                st["pkg_guess"] = prep.pkg      # never confirmed by the install diff: still clean it up
            pkg_for_cleanup = st["pkg"] or st.get("pkg_guess")

            after = None
            try:
                after = _step(lambda: phonestate.snapshot(adb))
                (run_dir / "after.txt").write_text(phonestate.format_snapshot(after))
                (run_dir / "state-changes.diff").write_text(phonestate.format_diff(phonestate.diff(before, after)))
            except Exception as e:  # noqa: BLE001
                warnings.append(f"after-snapshot failed: {e}")
            try:
                if collected:
                    warnings += _step(lambda: phonestate.cleanup(adb, pkg_for_cleanup, before, after if after is not None else before))
                else:
                    # evidence is still on the phone: keep the sample installed but stopped and disabled
                    targets = [pkg_for_cleanup] if pkg_for_cleanup else []
                    if after is not None:
                        targets += [p[8:] for p in phonestate.diff(before, after).get("packages", {}).get("added", [])]
                    if not targets:
                        warnings.append("collect failed and the sample package is unknown: check the phone by hand")
                    for tg in dict.fromkeys(targets):
                        qw = _step(lambda tg=tg: phonestate.quarantine(adb, tg))
                        warnings += qw
                        if qw:
                            add_warn("quarantine-failed")
            except Exception as e:  # noqa: BLE001
                warnings.append(f"cleanup failed: {e}")
            if collected:
                try:
                    if remove_work_dir(adb, cfg, warnings, st["tracer_launched"]):
                        st["late"] = True       # a slow start brought the tracer up after the stop
                        add_warn("late-tracer")
                except Exception as e:  # noqa: BLE001
                    warnings.append(f"could not remove {dev}: {e}")
            # 15. verify
            try:
                is_clean, why = _step(lambda: phonestate.is_clean(adb, baseline))
            except Exception as e:  # noqa: BLE001
                is_clean, why = False, [f"could not verify: {e}"]
            if st["late"]:
                is_clean = False
            if not is_clean:
                if collected:
                    add_abort("dirty")
                print("[detonate] WARNING: THE PHONE IS NOT CLEAN: " + "; ".join(why), file=sys.stderr)
            for w in warnings:
                print(f"[detonate] warning: {w}", file=sys.stderr)
            # 16-17. report
            if collected and st["started"] and (run_dir / "run.jsonl").exists():
                try:
                    fm = _load_findings()
                    prof, _name, pwarns = profiles.load_merged(cfg.profile_dir)
                    for w in pwarns:
                        print(f"[detonate] warning: {w}", file=sys.stderr)
                    html = fm.build_html(
                        str(run_dir / "run.jsonl"), prof,
                        marks_text=(run_dir / "run.jsonl.marks").read_text(errors="replace"),
                        meta=fm.parse_meta((run_dir / "meta.txt").read_text()),
                        badging=fm.parse_badging(prep.badging),
                        static_apk=fm._static_apk_or_none(str(prep.apk)), pkg=st["pkg"])
                    (run_dir / "report.html").write_text(html, encoding="utf-8")
                    say(f"report: {run_dir / 'report.html'}")
                    try:
                        opener(run_dir / "report.html")
                    except Exception as e:  # noqa: BLE001
                        print(f"[detonate] could not open the report: {e}", file=sys.stderr)
                except Exception as e:  # noqa: BLE001
                    print(f"[detonate] warning: report not built: {e}", file=sys.stderr)
        finally:
            for sg, h in old.items():
                try:
                    signal.signal(sg, h)
                except (ValueError, OSError):
                    pass

        if not collected:
            raise DetonateFailed(6, "collection failed: the run is kept on the phone and the sample is disabled, "
                                    "not uninstalled", run_dir)
        if not is_clean:
            raise DetonateFailed(5, "the phone is NOT clean after cleanup", run_dir)
        if error is not None:
            raise DetonateFailed(EXIT_RUN_ERROR, f"run error during {st['phase']}: {type(error).__name__}: {error}",
                                 run_dir)
        if interrupted:
            raise DetonateFailed(EXIT_INTERRUPTED, "interrupted: the run was stopped, collected and cleaned", run_dir)
        return run_dir
