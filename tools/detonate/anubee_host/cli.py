"""Computer-side anubee: `detonate` and friends run here; everything else is forwarded to the phone."""
import argparse
import os
import re
import sys

from . import config, preflight, run as runmod, setup as setupmod
from .adb import Adb, phone_cmd

HELP_TEXT = ("run a suspicious app safely on the lab phone and get a timeline page of what it did. "
             "Runs on your computer and drives anubee mod on the phone over USB.")

RESERVED = ("setup", "check", "report", "clean", "relearn")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _not_yet(name):
    def handler(args, adb):
        print(f"anubee {name}: not implemented yet", file=sys.stderr)
        return 1
    return handler


def _host(cfg, who):
    if cfg.hotspot_mode not in ("windows", "router"):
        print(f"anubee {who}: unknown hotspot_mode {cfg.hotspot_mode!r} (windows or router)", file=sys.stderr)
        return None
    return (preflight.WindowsHost if cfg.hotspot_mode == "windows" else preflight.RouterHost)(cfg)


def _check(args, adb) -> int:
    cfg = config.load()
    host = _host(cfg, "check")
    if host is None:
        return 2
    return preflight.check_main(adb if adb is not None else Adb(), cfg, host)


def _lab(who, adb):
    cfg = config.load()
    host = _host(cfg, who)
    return (cfg, host, adb if adb is not None else Adb()) if host is not None else None


def _setup(args, adb) -> int:
    lab = _lab("setup", adb)
    return 2 if lab is None else setupmod.setup_main(lab[0], lab[2], lab[1])


def _relearn(args, adb) -> int:
    lab = _lab("relearn", adb)
    return 2 if lab is None else setupmod.relearn_main(lab[0], lab[2], lab[1], args or None)


def _clean(args, adb) -> int:
    if any(a != "--discard" for a in args):
        print("usage: anubee clean [--discard]   (--discard deletes an uncollected run on the phone)", file=sys.stderr)
        return 2
    return setupmod.clean_main(config.load(), adb if adb is not None else Adb(), discard="--discard" in args)


def _report(args, adb) -> int:
    if len(args) != 1:
        print("usage: anubee report RUN_DIR", file=sys.stderr)
        return 2
    return setupmod.report_main(args[0], config.load())


# word -> handler(args: list[str], adb: Adb) -> int
HANDLERS = {w: _not_yet(w) for w in RESERVED}
HANDLERS.update(check=_check, setup=_setup, relearn=_relearn, clean=_clean, report=_report)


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


def _detonate(args, adb) -> int:
    p = argparse.ArgumentParser(prog="anubee detonate", add_help=False)
    p.add_argument("sample", nargs="?")
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("--family", default="unknown")
    p.add_argument("--minutes", type=float, default=4)
    p.add_argument("--no-grant", action="store_true")
    ns, _ = p.parse_known_args(args)
    if ns.help:
        print(HELP_TEXT)
        print("\nusage: anubee detonate SAMPLE [--family NAME] [--minutes N] [--no-grant]")
        print("       (SAMPLE is a path or a 64-hex sha256)")
        print("\nexit codes: 0 ok; 2 usage or sample refused; 3 preflight failed; 4 phone not clean or not ready"
              " before the run;\n  5 phone not clean after cleanup; 6 collect failed (run kept on the phone,"
              " sample disabled);\n  7 run error; 130 interrupted (stopped, collected and cleaned)."
              " Precedence: 6 > 5 > 7 > 130.")
        return 0
    s = ns.sample
    if not s or not (os.path.isfile(s) or SHA256_RE.match(s)):
        print("anubee detonate: a sample must be a path or a 64-hex sha256", file=sys.stderr)
        return 2
    if ns.minutes <= 0:
        print("anubee detonate: --minutes must be positive", file=sys.stderr)
        return 2
    cfg = config.load()
    host = _host(cfg, "detonate")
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
        print(f"anubee detonate: {e}", file=sys.stderr)
        if e.run_dir:
            print(f"anubee detonate: run kept in {e.run_dir}", file=sys.stderr)
        return e.code
    print(f"anubee detonate: done, {d}")
    return 0


def main(argv, adb=None) -> int:
    if not argv:
        print(HELP_TEXT)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "detonate":
        return _detonate(rest, adb)
    if cmd == "batch":
        print("anubee batch arrives in a later version", file=sys.stderr)
        return 2
    if cmd in HANDLERS:
        return HANDLERS[cmd](rest, adb)
    return forward(argv, adb if adb is not None else Adb())
