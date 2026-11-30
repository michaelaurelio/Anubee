# anubee — unified Android RASP / malware-analysis tracer.
#
# Single static aarch64 binary with two tracing engines (syscalls = kprobe,
# funcs = uprobe) behind a subcommand dispatcher. The BPF objects + skeletons are
# built with the HOST clang/bpftool (BPF is arch-neutral; CO-RE relocates against
# the device kernel at load time). The userspace loader is cross-compiled into a
# STATIC aarch64 binary you push to a rooted device.
#
# EASIEST BUILD (no host toolchain needed): ./scripts/build.sh  (runs this Makefile
# inside a container). Native build deps (Debian/Ubuntu) if you run `make` directly:
#   sudo apt install clang llvm bpftool gcc-aarch64-linux-gnu make git
#   sudo dpkg --add-architecture arm64 && sudo apt update
#   sudo apt install libelf-dev:arm64 zlib1g-dev:arm64 libzstd-dev:arm64 liblzma-dev:arm64
#   git submodule update --init --recursive      # vendored libbpf
#
#   make            # build build/anubee
#   make push       # adb push to /data/local/tmp
#   make regen-vmlinux   # rebuild vmlinux.h from kernel BTF (ANUBEE_VMLINUX_BTF)
#
# Why partial-link + objcopy: the two engines were independent programs that each
# own the global namespace (anubee exposes bare globals like `verbose`, `skel`,
# `out_print`). We `ld -r` each engine's objects into one relocatable object and
# localize every symbol except its single `cmd_*` entry, so they coexist in one
# binary without collisions and with near-zero source edits.

ARCH        := arm64
BPF_CLANG   ?= clang
BPFTOOL     ?= bpftool

# make pre-defines CC/AR as built-ins; override ONLY when still the default so an
# explicit `make CC=...` or exported env var still wins.
ifeq ($(origin CC),default)
CC          := aarch64-linux-gnu-gcc
endif
ifeq ($(origin AR),default)
AR          := aarch64-linux-gnu-ar
endif
# Cross binutils for the partial-link + localize step. Assigned unconditionally
# (not ?=): make predefines LD=ld, so ?= would be a no-op and leak the HOST
# linker into `ld -r`, which then rejects the aarch64 (EM_183) objects with
# "Relocations in generic ELF". A command-line `make LD=...` still overrides this.
LD          := aarch64-linux-gnu-ld
OBJCOPY     := aarch64-linux-gnu-objcopy

# Compiler-generated header dependencies. -MMD writes a .d per object next to it;
# -MP adds phony targets for each header so a deleted/renamed header never breaks
# the build. Threaded into every compile below and -include'd at the tail. This is
# what keeps a shared *.bpf.h / struct-header edit from silently shipping a stale
# BPF object (BLD1).
DEPFLAGS := -MMD -MP

BUILD       := build
SRC         := src
LIBBPF_SRC  := third_party/libbpf/src
LIBBPF_DEST := $(abspath $(BUILD)/libbpf)
LIBBPF_A    := $(LIBBPF_DEST)/lib/libbpf.a
LIBBPF_INC  := $(LIBBPF_DEST)/include

BIN         := $(BUILD)/anubee

# ---- BPF objects + skeletons ----------------------------------------------
SYSC_BPF_OBJ := $(BUILD)/syscalls.bpf.o
SYSC_SKEL    := $(BUILD)/syscalls.skel.h
FUNC_BPF_OBJ := $(BUILD)/funcs.bpf.o
FUNC_SKEL    := $(BUILD)/funcs.skel.h
LIB_BPF_OBJ  := $(BUILD)/lib.bpf.o
LIB_SKEL     := $(BUILD)/lib.skel.h
CORR_BPF_OBJ := $(BUILD)/correlate.bpf.o
CORR_SKEL    := $(BUILD)/correlate.skel.h
DUMP_BPF_OBJ := $(BUILD)/dump.bpf.o
DUMP_SKEL    := $(BUILD)/dump.skel.h
SYSCALLS_TBL := $(BUILD)/syscalls_gen.h
PROC_EVENT_BPF_OBJ := $(BUILD)/proc_event.bpf.o
PROC_EVENT_SKEL    := $(BUILD)/proc_event.skel.h
EXECVE_BPF_OBJ     := $(BUILD)/execve.bpf.o
EXECVE_SKEL        := $(BUILD)/execve.skel.h
PROP_READ_BPF_OBJ  := $(BUILD)/prop_read.bpf.o
PROP_READ_SKEL     := $(BUILD)/prop_read.skel.h
FILE_ACCESS_BPF_OBJ := $(BUILD)/file_access.bpf.o
FILE_ACCESS_SKEL    := $(BUILD)/file_access.skel.h
MASSDELETE_DETECT_BPF_OBJ := $(BUILD)/massdelete_detect.bpf.o
MASSDELETE_DETECT_SKEL    := $(BUILD)/massdelete_detect.skel.h
EXFIL_DETECT_BPF_OBJ := $(BUILD)/exfil_detect.bpf.o
EXFIL_DETECT_SKEL    := $(BUILD)/exfil_detect.skel.h
ACCESSIBILITY_DETECT_BPF_OBJ := $(BUILD)/accessibility_detect.bpf.o
ACCESSIBILITY_DETECT_SKEL    := $(BUILD)/accessibility_detect.skel.h
FILELESS_DETECT_BPF_OBJ := $(BUILD)/fileless_detect.bpf.o
FILELESS_DETECT_SKEL    := $(BUILD)/fileless_detect.skel.h
DEXLOAD_DETECT_BPF_OBJ  := $(BUILD)/dexload_detect.bpf.o
DEXLOAD_DETECT_SKEL     := $(BUILD)/dexload_detect.skel.h
NET_BPF_OBJ             := $(BUILD)/net.bpf.o
NET_SKEL                := $(BUILD)/net.skel.h
SCREENCAPTURE_DETECT_BPF_OBJ := $(BUILD)/screencapture_detect.bpf.o
SCREENCAPTURE_DETECT_SKEL    := $(BUILD)/screencapture_detect.skel.h
BINDER_API_BPF_OBJ := $(BUILD)/binder_api.bpf.o
BINDER_API_SKEL    := $(BUILD)/binder_api.skel.h

BPF_CFLAGS_COMMON := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I$(LIBBPF_INC) -I. $(DEPFLAGS)

# ---- userspace objects (compiled per engine, then localized) --------------
SYSC_CSRC := $(SRC)/syscalls/syscalls.c
FUNC_CSRC := $(SRC)/funcs/funcs.c $(SRC)/funcs/funcs_emit.c

# shared library-load tracing module (src/common), linked once; exports only its
# anubee_libtrace_* API (everything else localized, like the engines).
COMMON_CSRC := $(SRC)/common/lib_trace.c $(SRC)/common/proc_mem.c $(SRC)/common/launch.c \
               $(SRC)/common/probe_resolve.c $(SRC)/common/probe_spec_loader.c $(SRC)/common/trace_schema.c \
               $(SRC)/common/emit.c $(SRC)/common/decode.c $(SRC)/common/capabilities.c \
               $(SRC)/common/runtime.c $(SRC)/common/evqueue.c $(SRC)/common/symbolize.c \
               $(SRC)/common/maps.c $(SRC)/common/stack_snapshot.c \
               $(SRC)/common/cfi_unwind.c $(SRC)/common/dwarf.c \
               $(SRC)/common/dex.c $(SRC)/common/art_nterp.c \
               $(SRC)/common/managed_frame.c $(SRC)/common/art_buildid.c \
               $(SRC)/common/art_shadow.c \
               $(SRC)/common/sym_apk.c $(SRC)/common/sym_vdso.c $(SRC)/common/sym_jit.c \
               $(SRC)/common/sym_elf.c $(SRC)/common/sym_procmaps.c \
               $(SRC)/common/sym_fdhold.c \
               $(SRC)/common/coverage.c $(SRC)/common/syscall_table.c \
               $(SRC)/common/target_validate.c $(SRC)/common/pattern_match.c \
               $(SRC)/common/syscall_argtypes.c $(SRC)/common/jsonl_merge.c \
               $(SRC)/common/human_out.c $(SRC)/common/target_registry.c \
               $(SRC)/common/drain_progress.c $(SRC)/common/sha256.c \
               $(SRC)/common/binder_decode.c \
               $(SRC)/common/lab_mark.c
COMMON_OBJ  := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(COMMON_CSRC))
COMMON_PART := $(BUILD)/common.part.o
COMMON_API  := lab_mark_format cmd_mark anubee_libtrace_resolve_path anubee_libtrace_format_lib \
               anubee_libtrace_emit_lib anubee_libtrace_emit_unlib \
               anubee_libtrace_emit_packed apk_list_sos apk_so_count apk_so_get apk_so_at apk_so_at_pgoff \
               proc_mem_open proc_mem_read nterp_name \
               anubee_sh_exec anubee_resolve_uid anubee_get_pid_uid anubee_resolve_component \
               anubee_resolve_pkg_from_pid \
               anubee_launch_app anubee_launch_banner \
               is_duplicate \
               parse_custom_probe_spec parse_custom_probe_spec_ex load_probe_spec_file \
               spec_describe \
               resolve_custom_spec_for_path \
               resolve_custom_spec_matches_for_path custom_spec_matches_path \
               custom_spec_matches_apk resolve_custom_spec_in_apk \
               trace_type_name \
               jb_s jb_c jb_u64 jb_i64 jb_hex jb_esc jb_b64 \
               anubee_sink_open anubee_sink_emit anubee_sink_flush \
               anubee_sink_close anubee_sink_report \
               anubee_drops_report anubee_install_stop_handler anubee_round_pow2 \
               anubee_evq_init anubee_evq_push anubee_evq_pop anubee_evq_destroy \
               anubee_drain_progress_begin anubee_drain_progress_join \
               sha256_init sha256_update sha256_final_hex \
               flags_decode_arg decode_sockaddr render_fd fdc_drop \
               anubee_bpf_objects anubee_object_writes_target anubee_quiet_config_ok \
               seg_vaddr_to_off \
               sym_resolve sym_effective_pid sym_snapshot_pid sym_resolve_fb sym_flush_pid cfi_unwind_snapshot \
               sym_engine_new sym_parent_pid sym_maps_map sym_maps_unmap sym_resolve_at \
               cfi_unwind_snapshot_at sym_maps_dirty sym_maps_compact sym_maps_report \
               fdhold_note fdhold_close_all fdhold_count \
               anubee_parse_maps_line anubee_module_base_idx anubee_map_files_path \
               anubee_stack_snapshot_emit_json \
               anubee_managed_chain_build anubee_jcache_put anubee_jcache_get \
               anubee_jcache_reset anubee_managed_chain anubee_emit_cfi_stack_json \
               anubee_is_interp_frame \
               anubee_coverage_report anubee_drop_summary anubee_cfi_stop_name \
               anubee_art_naming_disabled \
               anubee_syscall_table anubee_syscall_table_count \
               validate_pid_or_package validate_have_selector \
               pm_is_glob pm_is_regex pm_match pm_regex \
               install_arg_types install_sock_args arg_fd_mask arg_sock_index arg_count \
               g_fd_args g_fd_args_count g_sock_args g_sock_args_count \
               g_arg_counts g_arg_counts_count \
               jsonl_merge \
               out_print err_print ts_print human_detail \
               target_registry target_registry_count target_registry_add find_target_by_entry_addr \
               binder_parse_parcel binder_cmd_name binder_flags_str binder_method_name \
               binder_emit_json

SYSC_OBJ := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(SYSC_CSRC))
FUNC_OBJ := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(FUNC_CSRC))

LIB_CSRC := $(SRC)/lib/lib.c
LIB_OBJ  := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(LIB_CSRC))

CORR_CSRC := $(SRC)/correlate/correlate.c $(SRC)/correlate/corr_emit.c
CORR_OBJ  := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(CORR_CSRC))
CORR_PART := $(BUILD)/correlate.part.o

DUMP_CSRC := $(SRC)/dump/dump.c $(SRC)/dump/rebuild.c $(SRC)/dump/dump_emit.c $(SRC)/dump/dump_args.c
DUMP_OBJ  := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(DUMP_CSRC))
DUMP_PART := $(BUILD)/dump.part.o

# trace: thin coordinator, no BPF object of its own — it drives the syscalls and
# funcs engines' setup/run/teardown phases (kept global in their part-links below).
TRACE_CSRC := $(SRC)/trace/trace.c $(SRC)/trace/trace_args.c
TRACE_OBJ  := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(TRACE_CSRC))
TRACE_PART := $(BUILD)/trace.part.o

MOD_CSRC   := $(SRC)/modules/mod_emit.c $(SRC)/modules/file_access_classify.c $(SRC)/modules/massdelete_detect_classify.c $(SRC)/modules/accessibility_detect_classify.c $(SRC)/modules/screencapture_detect_parse.c $(SRC)/modules/mod_names.c $(SRC)/modules/perm_watch_parse.c $(SRC)/modules/perm_watch.c $(SRC)/modules/binder_api_parse.c $(SRC)/modules/binder_names_load.c $(SRC)/modules/binder_api.c $(SRC)/modules/proc_event.c $(SRC)/modules/execve_classify.c $(SRC)/modules/sysret_pend.c $(SRC)/modules/execve.c $(SRC)/modules/prop_read_classify.c $(SRC)/modules/prop_read.c $(SRC)/modules/file_access.c $(SRC)/modules/massdelete_detect.c $(SRC)/modules/exfil_detect.c $(SRC)/modules/accessibility_detect.c $(SRC)/modules/fileless_detect.c $(SRC)/modules/dexload_detect_parse.c $(SRC)/modules/payload_store.c $(SRC)/modules/dexload_detect.c $(SRC)/modules/net_parse.c $(SRC)/modules/net.c $(SRC)/modules/fileless_detect_parse.c $(SRC)/modules/screencapture_detect.c $(SRC)/modules/mod.c
MOD_OBJ    := $(patsubst $(SRC)/%.c,$(BUILD)/%.o,$(MOD_CSRC))
MOD_PART   := $(BUILD)/mod.part.o
MOD_CFLAGS := -O2 -Wall -Wextra -I$(SRC) -I$(SRC)/modules -I$(BUILD) -I$(LIBBPF_INC) $(DEPFLAGS)

SYSC_PART := $(BUILD)/syscalls.part.o
FUNC_PART := $(BUILD)/funcs.part.o
LIB_PART  := $(BUILD)/lib.part.o
MAIN_OBJ  := $(BUILD)/main.o

# -I$(SRC) lets engines and the common module resolve "common/lib_trace.h".
SYSC_CFLAGS := -O2 -Wall -Wextra -I$(SRC) -I$(SRC)/syscalls -I$(BUILD) -I$(LIBBPF_INC) $(DEPFLAGS)
FUNC_CFLAGS := -O2 -Wall -Wextra -I$(SRC) -I$(SRC)/funcs -I$(BUILD) -I$(LIBBPF_INC) $(DEPFLAGS)
LIB_CFLAGS  := -O2 -Wall -Wextra -I$(SRC) -I$(SRC)/lib -I$(BUILD) -I$(LIBBPF_INC) $(DEPFLAGS)
CORR_CFLAGS := -O2 -Wall -Wextra -I$(SRC) -I$(SRC)/correlate -I$(BUILD) -I$(LIBBPF_INC) $(DEPFLAGS)
DUMP_CFLAGS := -O2 -Wall -Wextra -I$(SRC) -I$(SRC)/dump -I$(BUILD) -I$(LIBBPF_INC) $(DEPFLAGS)
TRACE_CFLAGS := -O2 -Wall -Wextra -I$(SRC) -I$(SRC)/trace -I$(LIBBPF_INC) $(DEPFLAGS)
COMMON_CFLAGS := -O2 -Wall -Wextra -I$(SRC) -I$(BUILD) -I$(LIBBPF_INC) $(DEPFLAGS)

# Static link: libelf (zstd-enabled) pulls in zstd+zlib; liblzma decodes
# .gnu_debugdata mini-debug-info in the symbolizer. Superset of both engines.
LINK_LIBS := $(LIBBPF_A) -lelf -lz -lzstd -llzma
LINK_FLAGS := -static -pthread

.PHONY: all push install-cli device-test test clean regen-vmlinux check-firewall capdump
all: $(BIN)

# ---- vmlinux.h (committed; regenerate manually only on kernel change) ------
# vmlinux.h is checked in and is the build input; no auto-rule regenerates it.
# Source BTF defaults to the host's live kernel. Override with a pulled device BTF:
#   make regen-vmlinux ANUBEE_VMLINUX_BTF=./vmlinux-device.btf
# See DOCUMENTATION.md — "Regenerating vmlinux.h (kernel BTF)".
ANUBEE_VMLINUX_BTF ?= /sys/kernel/btf/vmlinux
regen-vmlinux:
	$(BPFTOOL) btf dump file $(ANUBEE_VMLINUX_BTF) format c > vmlinux.h

# ---- vendored libbpf, cross-built static ----------------------------------
$(LIBBPF_A):
	@test -f $(LIBBPF_SRC)/libbpf.c || { echo "third_party/libbpf is empty — run: git submodule update --init --recursive"; exit 1; }
	mkdir -p $(LIBBPF_DEST)
	$(MAKE) -C $(LIBBPF_SRC) BUILD_STATIC_ONLY=1 \
		OBJDIR=$(LIBBPF_DEST)/obj DESTDIR=$(LIBBPF_DEST) \
		PREFIX= LIBDIR=/lib INCLUDEDIR=/include UAPIDIR=/include \
		CC=$(CC) AR=$(AR) install install_uapi_headers

# ---- BPF objects + skeletons (host clang) ---------------------------------
$(SYSC_BPF_OBJ): $(SRC)/syscalls/syscalls.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/syscalls -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(SYSC_SKEL): $(SYSC_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name syscalls > $@

$(FUNC_BPF_OBJ): $(SRC)/funcs/funcs.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/funcs -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(FUNC_SKEL): $(FUNC_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name funcs_bpf > $@

# lib engine BPF: minimal maps + uid gate, then #includes the shared probe.
$(LIB_BPF_OBJ): $(SRC)/lib/lib.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/lib -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(LIB_SKEL): $(LIB_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name anubee_lib > $@

# correlate engine BPF: span stack + entry uprobe + span-gated do_el0_svc kprobe.
$(CORR_BPF_OBJ): $(SRC)/correlate/correlate.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/correlate -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(CORR_SKEL): $(CORR_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name anubee_correlate > $@

# dump engine BPF: minimal maps + uid gate, then #includes the shared probe.
$(DUMP_BPF_OBJ): $(SRC)/dump/dump.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/dump -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(DUMP_SKEL): $(DUMP_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name anubee_dump > $@

# proc-event analyzer BPF: own ring buffer + uid gate + fork/exit tracepoints.
$(PROC_EVENT_BPF_OBJ): $(SRC)/modules/proc_event.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(PROC_EVENT_SKEL): $(PROC_EVENT_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name proc_event_bpf > $@

$(EXECVE_BPF_OBJ): $(SRC)/modules/execve.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(EXECVE_SKEL): $(EXECVE_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name execve_bpf > $@

$(PROP_READ_BPF_OBJ): $(SRC)/modules/prop_read.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(PROP_READ_SKEL): $(PROP_READ_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name prop_read_bpf > $@

$(FILE_ACCESS_BPF_OBJ): $(SRC)/modules/file_access.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(FILE_ACCESS_SKEL): $(FILE_ACCESS_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name file_access_bpf > $@

$(MASSDELETE_DETECT_BPF_OBJ): $(SRC)/modules/massdelete_detect.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(MASSDELETE_DETECT_SKEL): $(MASSDELETE_DETECT_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name massdelete_detect_bpf > $@

$(EXFIL_DETECT_BPF_OBJ): $(SRC)/modules/exfil_detect.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(EXFIL_DETECT_SKEL): $(EXFIL_DETECT_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name exfil_detect_bpf > $@

$(ACCESSIBILITY_DETECT_BPF_OBJ): $(SRC)/modules/accessibility_detect.bpf.c $(SRC)/modules/binder_token.bpf.h vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(ACCESSIBILITY_DETECT_SKEL): $(ACCESSIBILITY_DETECT_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name accessibility_detect_bpf > $@

$(FILELESS_DETECT_BPF_OBJ): $(SRC)/modules/fileless_detect.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(FILELESS_DETECT_SKEL): $(FILELESS_DETECT_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name fileless_detect_bpf > $@

$(DEXLOAD_DETECT_BPF_OBJ): $(SRC)/modules/dexload_detect.bpf.c vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(DEXLOAD_DETECT_SKEL): $(DEXLOAD_DETECT_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name dexload_detect_bpf > $@

$(NET_BPF_OBJ): $(SRC)/modules/net.bpf.c $(SRC)/modules/exfil_detect_addr.h vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(NET_SKEL): $(NET_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name net_bpf > $@

$(BINDER_API_BPF_OBJ): $(SRC)/modules/binder_api.bpf.c $(SRC)/modules/binder_token.bpf.h vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(BINDER_API_SKEL): $(BINDER_API_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name binder_api_bpf > $@

$(SCREENCAPTURE_DETECT_BPF_OBJ): $(SRC)/modules/screencapture_detect.bpf.c $(SRC)/modules/binder_token.bpf.h vmlinux.h $(LIBBPF_A)
	mkdir -p $(BUILD)
	$(BPF_CLANG) $(BPF_CFLAGS_COMMON) -I$(SRC) -I$(SRC)/modules -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true
$(SCREENCAPTURE_DETECT_SKEL): $(SCREENCAPTURE_DETECT_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< name screencapture_detect_bpf > $@

# ---- arm64 syscall name table (numbers resolved by the cross compiler) -----
$(SYSCALLS_TBL):
	mkdir -p $(BUILD)
	@echo '#include <sys/syscall.h>' | $(CC) -E -dM -xc - \
	  | awk '/^#define __NR_[a-z0-9_]+ / && !/__NR_syscalls/ { n=$$2; sub(/^__NR_/,"",n); print "{ __NR_" n ", \"" n "\" }," }' \
	  | sort -u > $@
	@[ -s $@ ] || { echo '{ -1, "?" },' > $@; }
	@echo "generated $@ ($$(wc -l < $@) entries)"

# ---- userspace objects ----------------------------------------------------
# syscalls engine objects depend on the generated skeleton + syscall table.
$(BUILD)/syscalls/%.o: $(SRC)/syscalls/%.c $(SYSC_SKEL) $(SYSCALLS_TBL) $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(SYSC_CFLAGS) -c $< -o $@

$(BUILD)/funcs/%.o: $(SRC)/funcs/%.c $(FUNC_SKEL) $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(FUNC_CFLAGS) -c $< -o $@

$(BUILD)/common/%.o: $(SRC)/common/%.c $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(COMMON_CFLAGS) -c $< -o $@

# syscall_table.c #includes the generated table (R9 residual); explicit
# first-build-ordering prerequisite, same reasoning as syscalls.o/correlate.o
# above — auto-deps (-MMD -MP) only catch this after a first successful compile.
$(BUILD)/common/syscall_table.o: $(SYSCALLS_TBL)

$(BUILD)/lib/%.o: $(SRC)/lib/%.c $(LIB_SKEL) $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(LIB_CFLAGS) -c $< -o $@

$(BUILD)/correlate/%.o: $(SRC)/correlate/%.c $(CORR_SKEL) $(SYSCALLS_TBL) $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(CORR_CFLAGS) -c $< -o $@

$(BUILD)/dump/%.o: $(SRC)/dump/%.c $(DUMP_SKEL) $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(DUMP_CFLAGS) -c $< -o $@

# trace has no BPF skeleton; it only needs the shared launch header + the engine
# driver symbols (resolved at the final link from the syscalls/funcs parts).
$(BUILD)/trace/%.o: $(SRC)/trace/%.c $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(TRACE_CFLAGS) -c $< -o $@

$(BUILD)/modules/%.o: $(SRC)/modules/%.c $(PROC_EVENT_SKEL) $(EXECVE_SKEL) $(PROP_READ_SKEL) $(FILE_ACCESS_SKEL) $(MASSDELETE_DETECT_SKEL) $(EXFIL_DETECT_SKEL) $(ACCESSIBILITY_DETECT_SKEL) $(FILELESS_DETECT_SKEL) $(DEXLOAD_DETECT_SKEL) $(NET_SKEL) $(SCREENCAPTURE_DETECT_SKEL) $(BINDER_API_SKEL) $(LIBBPF_A)
	mkdir -p $(dir $@)
	$(CC) $(MOD_CFLAGS) -c $< -o $@

$(MAIN_OBJ): $(SRC)/main.c
	mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Wextra $(DEPFLAGS) -c $< -o $@

# ---- engine driver symbol lists (AA3) --------------------------------------
# Each engine's {setup,run,teardown} triad, kept global below so a trace-style
# coordinator can drive multiple engines from one process. Must list exactly the
# symbols declared in src/common/engine_driver.h — tests/check_driver_symbols.sh
# (run by `make test`) fails the build if the two drift.
SYSC_DRIVER := syscalls_setup syscalls_run syscalls_teardown
FUNC_DRIVER := funcs_setup funcs_run funcs_teardown
LIB_DRIVER  := lib_setup lib_run lib_teardown
CORR_DRIVER := correlate_setup correlate_run correlate_teardown correlate_attach
DUMP_DRIVER := dump_setup dump_run dump_teardown

# ---- partial-link each engine + localize all but its cmd_* entry ----------
# syscalls/funcs/lib also export their setup/run/teardown phases so a trace-style
# coordinator can drive multiple engines from one process (everything else localized).
$(SYSC_PART): $(SYSC_OBJ)
	$(LD) -r -o $@ $(SYSC_OBJ)
	$(OBJCOPY) --keep-global-symbol=cmd_syscalls \
	           $(foreach s,$(SYSC_DRIVER),--keep-global-symbol=$(s)) $@

$(FUNC_PART): $(FUNC_OBJ)
	$(LD) -r -o $@ $(FUNC_OBJ)
	$(OBJCOPY) --keep-global-symbol=cmd_funcs \
	           $(foreach s,$(FUNC_DRIVER),--keep-global-symbol=$(s)) $@

$(COMMON_PART): $(COMMON_OBJ) Makefile
	$(LD) -r -o $@ $(COMMON_OBJ)
	$(OBJCOPY) $(foreach s,$(COMMON_API),--keep-global-symbol=$(s)) $@

$(LIB_PART): $(LIB_OBJ)
	$(LD) -r -o $@ $(LIB_OBJ)
	$(OBJCOPY) --keep-global-symbol=cmd_lib \
	           $(foreach s,$(LIB_DRIVER),--keep-global-symbol=$(s)) $@

$(CORR_PART): $(CORR_OBJ)
	$(LD) -r -o $@ $(CORR_OBJ)
	$(OBJCOPY) --keep-global-symbol=cmd_correlate \
	           $(foreach s,$(CORR_DRIVER),--keep-global-symbol=$(s)) $@

$(DUMP_PART): $(DUMP_OBJ)
	$(LD) -r -o $@ $(DUMP_OBJ)
	$(OBJCOPY) --keep-global-symbol=cmd_dump \
	           $(foreach s,$(DUMP_DRIVER),--keep-global-symbol=$(s)) $@

$(TRACE_PART): $(TRACE_OBJ)
	$(LD) -r -o $@ $(TRACE_OBJ)
	$(OBJCOPY) --keep-global-symbol=cmd_trace $@

$(MOD_PART): $(MOD_OBJ)
	$(LD) -r -o $@ $(MOD_OBJ)
	$(OBJCOPY) --keep-global-symbol=cmd_mod $@

# ---- final link -----------------------------------------------------------
$(BIN): $(MAIN_OBJ) $(COMMON_PART) $(SYSC_PART) $(FUNC_PART) $(LIB_PART) $(CORR_PART) $(DUMP_PART) $(TRACE_PART) $(MOD_PART) $(LIBBPF_A)
	$(CC) $(LINK_FLAGS) $(MAIN_OBJ) $(COMMON_PART) $(SYSC_PART) $(FUNC_PART) $(LIB_PART) $(CORR_PART) $(DUMP_PART) $(TRACE_PART) $(MOD_PART) -o $@ $(LINK_LIBS)
	@echo "built $@"; file $@ 2>/dev/null || true

push: $(BIN)
	adb push $(BIN) /data/local/tmp/anubee
	adb shell chmod 755 /data/local/tmp/anubee

install-cli:
	mkdir -p "$(HOME)/.local/bin"
	ln -sf "$(CURDIR)/tools/detonate/anubee-cli.py" "$(HOME)/.local/bin/anubee"
	@echo "installed $(HOME)/.local/bin/anubee -> $(CURDIR)/tools/detonate/anubee-cli.py"
	@case ":$$PATH:" in *":$(HOME)/.local/bin:"*) ;; *) echo "note: add $(HOME)/.local/bin to PATH" ;; esac

# Device-tier smoke: push fresh binary, assert each capability attaches + emits
# real output on the attached rooted device. ANUBEE_TEST_PKG / ANUBEE_TEST_TIMEOUT
# override target + window. See scripts/device-test.sh and the
# testing-anubee-on-device skill.
device-test: $(BIN)
	scripts/device-test.sh $(CAP)

check-firewall: $(BIN) $(BUILD)/capdump
	scripts/check-firewall.sh
	scripts/check-firewall.sh --selftest

# Host unit tests: pure-logic checks compiled with the HOST cc (no device, no
# cross-toolchain). Self-contained — depends only on the C sources under test.
HOST_CC ?= cc
capdump: $(BUILD)/capdump
$(BUILD)/capdump: tools/capdump.c src/common/capabilities.c src/common/capabilities.h
	@mkdir -p $(BUILD)
	$(HOST_CC) -Wall -Wextra -Isrc tools/capdump.c src/common/capabilities.c -o $@

test:
	@mkdir -p $(BUILD)
	@if echo 'int main(void){return 0;}' | $(HOST_CC) -x c - -lelf -o /dev/null 2>/dev/null; then \
	  $(HOST_CC) -Wall -Wextra -Isrc tests/test_probe_spec.c src/common/probe_resolve.c src/common/probe_spec_loader.c src/common/pattern_match.c src/common/maps.c src/common/sym_apk.c tests/pread_all_shim.c -o $(BUILD)/test_probe_spec -lelf && \
	  $(BUILD)/test_probe_spec; \
	  $(HOST_CC) -Wall -Wextra -Isrc tests/test_regex_resolve.c src/common/probe_resolve.c src/common/pattern_match.c src/common/maps.c src/common/sym_apk.c tests/pread_all_shim.c -o $(BUILD)/test_regex_resolve -lelf && \
	  $(BUILD)/test_regex_resolve; \
	  $(HOST_CC) -Wall -Wextra -Isrc tests/test_apk_resolve.c src/common/probe_resolve.c src/common/pattern_match.c src/common/maps.c src/common/sym_apk.c tests/pread_all_shim.c -o $(BUILD)/test_apk_resolve -lelf && \
	  $(BUILD)/test_apk_resolve; \
	 else \
	  echo "skip: libelf-dev not installed, skipping test_probe_spec/test_regex_resolve (apt install libelf-dev)"; \
	 fi
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_pattern_match.c src/common/pattern_match.c -o $(BUILD)/test_pattern_match
	$(BUILD)/test_pattern_match
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dump_pattern.c src/dump/rebuild.c src/common/proc_mem.c src/common/maps.c src/common/pattern_match.c src/common/emit.c src/dump/dump_emit.c src/common/trace_schema.c src/common/sha256.c src/common/sym_apk.c tests/pread_all_shim.c -o $(BUILD)/test_dump_pattern
	$(BUILD)/test_dump_pattern
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dump_walk.c src/dump/rebuild.c src/common/proc_mem.c src/common/maps.c src/common/pattern_match.c src/common/emit.c src/dump/dump_emit.c src/common/trace_schema.c src/common/sha256.c src/common/sym_apk.c tests/pread_all_shim.c -o $(BUILD)/test_dump_walk
	$(BUILD)/test_dump_walk
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_engine_args.c src/common/target_validate.c -o $(BUILD)/test_engine_args
	$(BUILD)/test_engine_args
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_sym_apk.c src/common/sym_apk.c -o $(BUILD)/test_sym_apk -lpthread
	$(BUILD)/test_sym_apk
	@if echo 'int main(void){return 0;}' | $(HOST_CC) -x c - -lelf -llzma -o /dev/null 2>/dev/null; then \
	  $(HOST_CC) -Wall -Wextra -Isrc tests/test_sym_elf.c src/common/sym_elf.c src/common/sym_fdhold.c src/common/maps.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_sym_elf -lelf -llzma -lpthread && \
	  $(BUILD)/test_sym_elf; \
	  $(HOST_CC) -Wall -Wextra -Isrc tests/test_elf_exec_base.c src/common/sym_procmaps.c src/common/sym_elf.c src/common/sym_fdhold.c src/common/sym_apk.c src/common/maps.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_elf_exec_base -lelf -llzma -lpthread && \
	  $(BUILD)/test_elf_exec_base; \
	  $(HOST_CC) -Wall -Wextra -Isrc tests/test_pm_retain.c src/common/sym_procmaps.c src/common/maps.c src/common/sym_elf.c src/common/sym_fdhold.c src/common/sym_apk.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_pm_retain -lelf -llzma -lpthread && \
	  $(BUILD)/test_pm_retain; \
	  $(HOST_CC) -Wall -Wextra -Isrc tests/test_pm_events.c src/common/sym_procmaps.c src/common/maps.c src/common/sym_elf.c src/common/sym_fdhold.c src/common/sym_apk.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_pm_events -lelf -llzma -lpthread && \
	  $(BUILD)/test_pm_events; \
	else \
	  echo "skip: libelf-dev/liblzma-dev not installed, skipping test_sym_elf/test_elf_exec_base/test_pm_retain/test_pm_events"; \
	fi
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_trace_schema.c src/common/trace_schema.c -o $(BUILD)/test_trace_schema
	$(BUILD)/test_trace_schema
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_sym_pid.c -o $(BUILD)/test_sym_pid
	$(BUILD)/test_sym_pid
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_maps_parse.c src/common/maps.c -o $(BUILD)/test_maps_parse
	$(BUILD)/test_maps_parse
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_fdhold.c src/common/sym_fdhold.c src/common/maps.c -o $(BUILD)/test_fdhold -lpthread
	$(BUILD)/test_fdhold
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_sha256.c src/common/sha256.c -o $(BUILD)/test_sha256
	$(BUILD)/test_sha256
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_emit.c src/common/emit.c -o $(BUILD)/test_emit
	$(BUILD)/test_emit
	$(HOST_CC) -Wall -Wextra -fsanitize=address,undefined -g -Isrc tests/test_decode.c src/common/decode.c -o $(BUILD)/test_decode
	$(BUILD)/test_decode
	$(HOST_CC) -Wall -Wextra -fsanitize=address,undefined -g -Isrc tests/test_binder_decode.c src/common/binder_decode.c src/common/emit.c -o $(BUILD)/test_binder_decode
	$(BUILD)/test_binder_decode
	$(HOST_CC) -Wall -Wextra -fsanitize=address,undefined -g -Isrc tests/test_binder_capture.c -o $(BUILD)/test_binder_capture
	$(BUILD)/test_binder_capture
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_funcs_emit.c src/funcs/funcs_emit.c src/common/emit.c src/common/trace_schema.c src/common/decode.c -o $(BUILD)/test_funcs_emit
	$(BUILD)/test_funcs_emit
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_corr_emit.c src/correlate/corr_emit.c src/common/emit.c src/common/decode.c src/common/trace_schema.c -o $(BUILD)/test_corr_emit
	$(BUILD)/test_corr_emit
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_lib_trace_emit.c src/common/lib_trace.c src/common/emit.c src/common/maps.c src/common/human_out.c -o $(BUILD)/test_lib_trace_emit -lpthread
	$(BUILD)/test_lib_trace_emit
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_capabilities.c src/common/capabilities.c -o $(BUILD)/test_capabilities
	$(BUILD)/test_capabilities
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_trace_args.c src/trace/trace_args.c -o $(BUILD)/test_trace_args
	$(BUILD)/test_trace_args
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_jsonl_merge.c src/common/jsonl_merge.c -o $(BUILD)/test_jsonl_merge
	$(BUILD)/test_jsonl_merge
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_runtime.c src/common/runtime.c -o $(BUILD)/test_runtime
	$(BUILD)/test_runtime
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_evqueue.c src/common/evqueue.c -o $(BUILD)/test_evqueue -lpthread
	$(BUILD)/test_evqueue
	$(HOST_CC) -Wall -Wextra -fsanitize=address,undefined -g -Isrc tests/test_sysc_evpack.c src/common/evqueue.c -o $(BUILD)/test_sysc_evpack -lpthread
	$(BUILD)/test_sysc_evpack
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_unwind_regs.c src/common/stack_snapshot.c src/common/emit.c src/common/trace_schema.c -o $(BUILD)/test_unwind_regs
	$(BUILD)/test_unwind_regs
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_stack_snapshot.c src/common/stack_snapshot.c src/common/emit.c src/common/trace_schema.c -o $(BUILD)/test_stack_snapshot
	$(BUILD)/test_stack_snapshot
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dwarf.c src/common/dwarf.c -o $(BUILD)/test_dwarf
	$(BUILD)/test_dwarf
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_cfi_parse.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_cfi_parse
	$(BUILD)/test_cfi_parse
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_cfi_step.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_cfi_step
	$(BUILD)/test_cfi_step
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_cfi_elf.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_cfi_elf
	$(BUILD)/test_cfi_elf tests/fixtures/debug_frame_sample.elf
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_cfi_eh.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_cfi_eh
	$(BUILD)/test_cfi_eh tests/fixtures/eh_frame_sample.so
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_cfi_load.c src/common/cfi_unwind.c src/common/dwarf.c -o $(BUILD)/test_cfi_load
	$(BUILD)/test_cfi_load tests/fixtures/eh_frame_sample.so tests/fixtures/debug_frame_sample.elf
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dex.c src/common/dex.c -o $(BUILD)/test_dex
	$(BUILD)/test_dex tests/fixtures/sample.dex
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_art_nterp.c src/common/art_nterp.c src/common/art_buildid.c src/common/dex.c src/common/proc_mem.c src/common/maps.c -o $(BUILD)/test_art_nterp -lpthread
	$(BUILD)/test_art_nterp tests/fixtures/sample.dex
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_art_buildid.c src/common/art_buildid.c src/common/maps.c -o $(BUILD)/test_art_buildid
	$(BUILD)/test_art_buildid
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_art_shadow.c src/common/art_shadow.c src/common/art_nterp.c src/common/art_buildid.c src/common/dex.c src/common/maps.c src/common/proc_mem.c -o $(BUILD)/test_art_shadow -lpthread
	$(BUILD)/test_art_shadow tests/fixtures/sample.dex
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_snapshot_gate.c -o $(BUILD)/test_snapshot_gate
	$(BUILD)/test_snapshot_gate
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_drain_progress.c -o $(BUILD)/test_drain_progress -lpthread
	$(BUILD)/test_drain_progress
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_managed_frame.c src/common/managed_frame.c src/common/emit.c -o $(BUILD)/test_managed_frame -lpthread
	$(BUILD)/test_managed_frame
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_maps.c src/common/maps.c -o $(BUILD)/test_maps
	$(BUILD)/test_maps
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_target_args.c -o $(BUILD)/test_target_args
	$(BUILD)/test_target_args
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_mod_emit.c src/modules/mod_emit.c src/modules/sysret_pend.c src/modules/perm_watch_parse.c src/modules/binder_api_parse.c src/common/emit.c src/common/trace_schema.c -o $(BUILD)/test_mod_emit
	$(BUILD)/test_mod_emit
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dump_emit.c src/dump/dump_emit.c src/common/emit.c src/common/trace_schema.c -o $(BUILD)/test_dump_emit
	$(BUILD)/test_dump_emit
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dump_args.c src/dump/dump_args.c -o $(BUILD)/test_dump_args
	$(BUILD)/test_dump_args
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dump_check.c src/dump/rebuild.c src/common/proc_mem.c src/common/maps.c src/common/pattern_match.c src/common/emit.c src/dump/dump_emit.c src/common/trace_schema.c src/common/sha256.c src/common/sym_apk.c tests/pread_all_shim.c -o $(BUILD)/test_dump_check
	$(BUILD)/test_dump_check
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_file_access_classify.c src/modules/file_access_classify.c -o $(BUILD)/test_file_access_classify
	$(BUILD)/test_file_access_classify
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_massdelete_detect_classify.c src/modules/massdelete_detect_classify.c -o $(BUILD)/test_massdelete_detect_classify
	$(BUILD)/test_massdelete_detect_classify
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_accessibility_detect_classify.c src/modules/accessibility_detect_classify.c -o $(BUILD)/test_accessibility_detect_classify
	$(BUILD)/test_accessibility_detect_classify
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_screencapture_detect_parse.c src/modules/screencapture_detect_parse.c -o $(BUILD)/test_screencapture_detect_parse
	$(BUILD)/test_screencapture_detect_parse
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_dexload_detect_parse.c src/modules/dexload_detect_parse.c src/common/sha256.c -o $(BUILD)/test_dexload_detect_parse
	$(BUILD)/test_dexload_detect_parse
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_fileless_detect_parse.c src/modules/fileless_detect_parse.c -o $(BUILD)/test_fileless_detect_parse
	$(BUILD)/test_fileless_detect_parse
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_payload_store.c src/modules/payload_store.c src/modules/dexload_detect_parse.c src/common/proc_mem.c src/common/sha256.c -o $(BUILD)/test_payload_store
	$(BUILD)/test_payload_store
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_prop_read_classify.c src/modules/prop_read_classify.c -o $(BUILD)/test_prop_read_classify
	$(BUILD)/test_prop_read_classify
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_execve_classify.c src/modules/execve_classify.c -o $(BUILD)/test_execve_classify
	$(BUILD)/test_execve_classify
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_sysret_pend.c src/modules/sysret_pend.c -o $(BUILD)/test_sysret_pend
	$(BUILD)/test_sysret_pend
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_net_parse.c src/modules/net_parse.c -o $(BUILD)/test_net_parse
	$(BUILD)/test_net_parse
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_mod_names.c src/modules/mod_names.c -o $(BUILD)/test_mod_names
	$(BUILD)/test_mod_names
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_exfil_detect_addr.c -o $(BUILD)/test_exfil_detect_addr
	$(BUILD)/test_exfil_detect_addr
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_perm_watch_parse.c src/modules/perm_watch_parse.c -o $(BUILD)/test_perm_watch_parse
	$(BUILD)/test_perm_watch_parse
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_pkg_name.c -o $(BUILD)/test_pkg_name
	$(BUILD)/test_pkg_name
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_binder_api_parse.c src/modules/binder_api_parse.c -o $(BUILD)/test_binder_api_parse
	$(BUILD)/test_binder_api_parse tests/fixtures/binder_stub.dex tests/fixtures/binder_stub.jar tests/fixtures/binder_stub_dd.jar
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_syscall_index.c -o $(BUILD)/test_syscall_index
	$(BUILD)/test_syscall_index
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_syscalls_attribution.c -o $(BUILD)/test_syscalls_attribution
	$(BUILD)/test_syscalls_attribution
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_sysc_scope.c -o $(BUILD)/test_sysc_scope
	$(BUILD)/test_sysc_scope
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_lib_seed.c src/common/pattern_match.c -o $(BUILD)/test_lib_seed
	$(BUILD)/test_lib_seed
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_coverage.c src/common/coverage.c src/common/emit.c -o $(BUILD)/test_coverage
	$(BUILD)/test_coverage
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_lab_mark.c src/common/lab_mark.c src/common/emit.c -o $(BUILD)/test_lab_mark
	$(BUILD)/test_lab_mark
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_human_out.c src/common/human_out.c -o $(BUILD)/test_human_out -lpthread
	$(BUILD)/test_human_out
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_syscall_argtypes.c -o $(BUILD)/test_syscall_argtypes
	$(BUILD)/test_syscall_argtypes
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_syscall_strargs.c -o $(BUILD)/test_syscall_strargs
	$(BUILD)/test_syscall_strargs
	$(HOST_CC) -Wall -Wextra -Isrc tests/test_target_registry.c src/common/target_registry.c src/common/maps.c -o $(BUILD)/test_target_registry -lpthread
	$(BUILD)/test_target_registry
	sh tests/check_driver_symbols.sh
	@if command -v python3 >/dev/null 2>&1; then python3 tools/mod-view/test_mod_findings.py; \
	 else echo "skip: python3 not available for the mod findings test"; fi
	sh tests/check_argp_errors.sh
	@if command -v python3 >/dev/null 2>&1; then python3 tools/detonate/test_adb.py && python3 tools/detonate/test_cli.py && python3 tools/detonate/test_config.py && python3 tools/detonate/test_fakenet.py && python3 tools/detonate/test_jail.py && python3 tools/detonate/test_preflight.py && python3 tools/detonate/test_profiles.py && python3 tools/detonate/test_sample.py && python3 tools/detonate/test_phonestate.py && python3 tools/detonate/test_run.py && python3 tools/detonate/test_setup.py; \
	 else echo "skip: python3 not available for the detonate tests"; fi
	@if command -v node >/dev/null 2>&1; then node --test 'tools/mod-view/test_*.mjs'; \
	 else echo "skip: node not available for the mod-view tests"; fi
	@if command -v python3 >/dev/null 2>&1 && python3 -c "import duckdb" 2>/dev/null; then \
	  python3 tools/anubee-mcp/test_unified_ingest.py; \
	  python3 tools/anubee-mcp/test_mcp_structured_tools.py; \
	  python3 tools/anubee-mcp/test_incidents.py; \
	 else \
	  echo "skip: python3+duckdb not available for anubee-mcp ingest test"; \
	 fi

clean:
	rm -rf $(BUILD)

# ---- auto-generated header deps (-MMD -MP) --------------------------------
# Absent on a clean build → -include (leading dash) keeps the first pass silent;
# the explicit source + generated-skeleton/table + vmlinux.h + libbpf.a prereqs
# above guarantee correct first-build ordering. Thereafter these carry every
# fine-grained header dependency, so a shared *.bpf.h / struct-header edit rebuilds
# exactly the objects that include it, all the way to $(BIN).
ALL_OBJS     := $(SYSC_OBJ) $(FUNC_OBJ) $(COMMON_OBJ) $(LIB_OBJ) $(CORR_OBJ) \
                $(DUMP_OBJ) $(TRACE_OBJ) $(MOD_OBJ) $(MAIN_OBJ)
ALL_BPF_OBJS := $(SYSC_BPF_OBJ) $(FUNC_BPF_OBJ) $(LIB_BPF_OBJ) $(CORR_BPF_OBJ) \
                $(DUMP_BPF_OBJ) $(PROC_EVENT_BPF_OBJ) $(EXECVE_BPF_OBJ) $(PROP_READ_BPF_OBJ) \
                $(FILE_ACCESS_BPF_OBJ) $(MASSDELETE_DETECT_BPF_OBJ) $(EXFIL_DETECT_BPF_OBJ) \
                $(ACCESSIBILITY_DETECT_BPF_OBJ) $(FILELESS_DETECT_BPF_OBJ) $(DEXLOAD_DETECT_BPF_OBJ) $(NET_BPF_OBJ) $(SCREENCAPTURE_DETECT_BPF_OBJ) $(BINDER_API_BPF_OBJ)
-include $(ALL_OBJS:.o=.d) $(ALL_BPF_OBJS:.o=.d)
