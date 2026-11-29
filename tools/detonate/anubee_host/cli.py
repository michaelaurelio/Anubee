"""Computer-side anubee: `detonate` and friends run here; everything else is forwarded to the phone."""
import argparse
import os
import re
import sys

from . import config, preflight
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


def _check(args, adb) -> int:
    cfg = config.load()
    if cfg.hotspot_mode not in ("windows", "router"):
        print(f"anubee check: unknown hotspot_mode {cfg.hotspot_mode!r} (windows or router)", file=sys.stderr)
        return 2
    host = (preflight.WindowsHost if cfg.hotspot_mode == "windows" else preflight.RouterHost)(cfg)
    return preflight.check_main(adb if adb is not None else Adb(), cfg, host)


# word -> handler(args: list[str], adb: Adb) -> int ; later tasks replace these
HANDLERS = {w: _not_yet(w) for w in RESERVED}
HANDLERS["check"] = _check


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
    ns, _ = p.parse_known_args(args)
    if ns.help:
        print(HELP_TEXT)
        print("\nusage: anubee detonate SAMPLE   (SAMPLE is a path or a 64-hex sha256)")
        return 0
    s = ns.sample
    if not s or not (os.path.isfile(s) or SHA256_RE.match(s)):
        print("anubee detonate: a sample must be a path or a 64-hex sha256", file=sys.stderr)
        return 2
    print("anubee detonate: not implemented yet", file=sys.stderr)
    return 1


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
