"""Computer-side anubee: `mod lab` runs here; everything else is forwarded to the phone."""
import argparse
import os
import re
import subprocess
import sys

from . import config, preflight, run as runmod, setup as setupmod
from .adb import Adb, phone_cmd, sh_quote

HELP_TEXT = ("anubee (host CLI) — runs 'mod lab' on your PC and forwards other commands "
             "to /data/local/tmp/anubee on the phone.")

RESERVED = ("setup", "check", "detonate", "report", "clean", "relearn", "batch")
COMMANDS = ("anubee mod lab setup                  one-time lab install: jail, baseline, Wi-Fi join\n"
            "anubee mod lab check                  verify the lab is isolated\n"
            "anubee mod lab detonate <sample>      run one sample (.apk/.zip path, or 64-hex sha256 cached in ~/anubee-lab/samples/)\n"
            "anubee mod lab report <run_dir>       rebuild a run's report page\n"
            "anubee mod lab clean [--discard]      bring the phone back to the clean baseline\n"
            "anubee mod lab relearn [<pkg>...]     learn the device noise layer\n"
            "anubee mod lab batch                  reserved, arrives in a later version\n"
            "anubee <anything else>                forwarded to the anubee on the phone")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _batch(args, adb) -> int:
    print("anubee mod lab batch arrives in a later version", file=sys.stderr)
    return 2


def _host(cfg, who):
    if cfg.hotspot_mode not in ("windows", "router"):
        print(f"anubee {who}: unknown hotspot_mode {cfg.hotspot_mode!r} (windows or router)", file=sys.stderr)
        return None
    return (preflight.WindowsHost if cfg.hotspot_mode == "windows" else preflight.RouterHost)(cfg)


def _check(args, adb) -> int:
    cfg = config.load()
    host = _host(cfg, "mod lab check")
    if host is None:
        return 2
    return preflight.check_main(adb if adb is not None else Adb(), cfg, host)


def _lab(who, adb):
    cfg = config.load()
    host = _host(cfg, who)
    return (cfg, host, adb if adb is not None else Adb()) if host is not None else None


def _setup(args, adb) -> int:
    lab = _lab("mod lab setup", adb)
    return 2 if lab is None else setupmod.setup_main(lab[0], lab[2], lab[1],
                                                     make_host=lambda c: _host(c, "mod lab setup"))


def _relearn(args, adb) -> int:
    lab = _lab("mod lab relearn", adb)
    return 2 if lab is None else setupmod.relearn_main(lab[0], lab[2], lab[1], args or None)


def _clean(args, adb) -> int:
    if any(a != "--discard" for a in args):
        print("usage: anubee mod lab clean [--discard]   (--discard deletes an uncollected run on the phone)", file=sys.stderr)
        return 2
    return setupmod.clean_main(config.load(), adb if adb is not None else Adb(), discard="--discard" in args)


def _report(args, adb) -> int:
    if len(args) != 1:
        print("usage: anubee mod lab report <run_dir>", file=sys.stderr)
        return 2
    return setupmod.report_main(args[0], config.load())


def _usage():
    print("usage: anubee mod lab <command> [args...]")
    print("\ncommands:\n  " + COMMANDS.replace("\n", "\n  "))
    print("\n<sample> is a path to a .apk/.zip, or a 64-hex sha256 cached in ~/anubee-lab/samples/"
          " (hash lookup requires a MalwareBazaar key/cache; pass a file path if you have a local file)."
          "\n--family <name> is optional (defaults to 'unknown' when the malware family is not yet known).")
    print("\nexit codes: 0 ok; 2 usage or sample refused; 3 preflight failed; 4 phone not clean or not ready"
          " before the run;\n  5 phone not clean after cleanup; 6 collect failed (run kept on the phone,"
          " sample disabled);\n  7 run error; 130 interrupted (stopped, collected and cleaned)."
          " Precedence: 6 > 5 > 7 > 130.")


def _detonate(args, adb) -> int:
    p = argparse.ArgumentParser(prog="anubee mod lab detonate", add_help=False, allow_abbrev=False)
    p.add_argument("sample", nargs="?")
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("--family", default="unknown")
    p.add_argument("--minutes", type=float, default=4)
    p.add_argument("--no-grant", action="store_true")
    try:
        ns = p.parse_args(args)
    except SystemExit:           # argparse already printed what it did not understand
        return 2
    if ns.help:
        print(HELP_TEXT)
        print()
        _usage()
        return 0
    s = ns.sample
    if not s or not (os.path.isfile(s) or SHA256_RE.match(s)):
        print("anubee mod lab detonate: a sample must be a path or a 64-hex sha256 (see --help)",
              file=sys.stderr)
        return 2
    if ns.minutes <= 0:
        print("anubee mod lab detonate: --minutes must be positive", file=sys.stderr)
        return 2
    cfg = config.load()
    host = _host(cfg, "mod lab detonate")
    if host is None:
        return 2
    extra = {}
    ks = config.read_secret("keystore", cfg.profile_dir)   # else run.py's lab default applies
    if ks:
        extra["ks_pass"] = ks
    try:
        d = runmod.detonate(s, cfg, adb if adb is not None else Adb(), host, minutes=ns.minutes,
                            grant=not ns.no_grant, family=ns.family, **extra)
    except runmod.DetonateFailed as e:
        print(f"anubee mod lab detonate: {e}", file=sys.stderr)
        if e.run_dir:
            print(f"anubee mod lab detonate: run kept in {e.run_dir}", file=sys.stderr)
        return e.code
    print(f"anubee mod lab detonate: done, {d}")
    return 0


# word -> handler(args: list[str], adb: Adb) -> int
HANDLERS = dict(check=_check, setup=_setup, detonate=_detonate, relearn=_relearn,
                clean=_clean, report=_report, batch=_batch)
assert set(HANDLERS) == set(RESERVED)


# status marker on its own line; the bare echo guarantees it starts a line even
# when the command's output has no trailing newline (that one newline is removed again)
RC_SUFFIX = '; rc=$?; echo; echo "__rc=$rc"'


def forward(args, adb) -> int:
    """Run the phone's anubee with args; return its exit status (255 if adb died)."""
    out = adb.su(phone_cmd(args) + RC_SUFFIX)
    m = None
    for m in re.finditer(r"(?:^|\n)__rc=(\d+)\n?\s*$", out):
        pass
    if m is None:
        sys.stdout.write(out)
        print("anubee: lost the phone (no exit status from adb); is it connected and unlocked?",
              file=sys.stderr)
        return 255
    body = out[:m.start()]          # the newline before the marker is the echo's, not the command's
    sys.stdout.write(body)
    return int(m.group(1))


def forward_live(args, *, runner=subprocess.run, isatty=None) -> int:
    """Run the phone's anubee interactively: live stdout/stderr, no timeout, Ctrl-C forwarded via PTY."""
    tty = (sys.stdin.isatty() and sys.stdout.isatty()) if isatty is None else isatty
    argv = ["adb", "shell"] + (["-t"] if tty else []) + ["su -c " + sh_quote(phone_cmd(args))]
    try:
        return runner(argv).returncode
    except KeyboardInterrupt:
        return 130


def _lab_cmd(args, adb) -> int:
    if not args or args[0] in ("-h", "--help"):
        print(HELP_TEXT)
        print()
        _usage()
        return 0
    if args[0] in HANDLERS:
        return HANDLERS[args[0]](args[1:], adb)
    print(f"anubee mod lab: unknown command {args[0]!r} (see --help)", file=sys.stderr)
    return 2


def main(argv, adb=None) -> int:
    if not argv:
        print(HELP_TEXT)
        print("\ncommands:\n  " + COMMANDS.replace("\n", "\n  "))
        return 0
    if len(argv) >= 2 and argv[0] == "mod" and argv[1] == "lab":
        return _lab_cmd(argv[2:], adb)
    if adb is None:
        return forward_live(argv)
    return forward(argv, adb)
