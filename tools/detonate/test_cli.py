#!/usr/bin/env python3
# Self-asserting tests for the anubee launcher (cli.main).
# Run: python3 tools/detonate/test_cli.py  (no pytest dependency)
import contextlib
import io
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "testdata"))
from anubee_host import cli  # noqa: E402
from anubee_host.adb import phone_cmd  # noqa: E402
from fakeadb import FakeAdb  # noqa: E402

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


def run(argv, adb=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv, adb=adb)
    return rc, out.getvalue(), err.getvalue()


HELP_START = ("run a suspicious app safely on the lab phone and get a timeline page of what it did. "
              "Runs on your computer and drives anubee mod on the phone over USB.")


def test_help_text():
    rc, out, _ = run(["detonate", "--help"])
    check(rc == 0 and out.startswith(HELP_START), f"help starts verbatim: {out[:80]!r}")
    rc, out, _ = run(["detonate", "--help"])
    check(all(x in out for x in ("exit codes", "7 run error", "130 interrupted")), "help documents exit codes incl. 7 and 130")


def test_detonate_rejects_bad_sample_word():
    with tempfile.TemporaryDirectory() as d:
        cwd = os.getcwd()
        os.chdir(d)
        try:
            rc, out, err = run(["detonate", "foo"])
        finally:
            os.chdir(cwd)
    check(rc == 2, f"bad sample returns 2, got {rc}")
    check("path or a 64-hex sha256" in out + err, "message explains what a sample is")
    rc, _, _ = run(["detonate"])
    check(rc == 2, "missing sample returns 2")


def test_detonate_wires_to_run_and_maps_exit_codes():
    saved = cli.runmod.detonate
    seen = {}

    def fake(sample, cfg, adb, host, **kw):
        seen.update(sample=sample, kw=kw)
        if sample == "b" * 64:
            raise cli.runmod.DetonateFailed(4, "dirty", None)
        return "/runs/r"
    cli.runmod.detonate = fake
    try:
        rc, out, _ = run(["detonate", "a" * 64, "--family", "f", "--minutes", "2", "--no-grant"], adb=object())
        check(rc == 0 and seen["sample"] == "a" * 64 and seen["kw"] == {"minutes": 2.0, "grant": False, "family": "f"},
              f"wired: {rc} {seen}")
        rc, _, err = run(["detonate", "b" * 64], adb=object())
        check(rc == 4 and "dirty" in err, f"exit code passes through: {rc}")
        rc, _, _ = run(["detonate", "a" * 64, "--minutes", "0"], adb=object())
        check(rc == 2, "non-positive minutes is usage")
    finally:
        cli.runmod.detonate = saved


def test_reserved_words_route():
    saved = dict(cli.HANDLERS)
    try:
        for w in ["setup", "check", "report", "clean", "relearn"]:
            seen = []
            cli.HANDLERS[w] = lambda args, adb, w=w, seen=seen: seen.append((w, args)) or 7
            rc, _, _ = run(["detonate", w, "--x"])
            check(rc == 7 and seen == [(w, ["--x"])], f"detonate {w} routes to its handler")
            cli.HANDLERS[w] = saved[w]
    finally:
        cli.HANDLERS.update(saved)


def test_reserved_word_beats_a_file_of_that_name():
    saved = dict(cli.HANDLERS)
    seen = []
    cli.HANDLERS["check"] = lambda args, adb: seen.append(args) or 7
    with tempfile.TemporaryDirectory() as d:
        cwd = os.getcwd()
        os.chdir(d)
        try:
            open("check", "wb").write(b"PK")
            rc, _, _ = run(["detonate", "check"])
            check(rc == 7 and seen == [[]], f"detonate check routes to preflight although ./check exists: {rc} {seen}")
            rc, _, err = run(["detonate", "--family", "x", "check"])
            check(rc == 2 and "is a command" in err and len(seen) == 1, f"word after flags is refused, not run: {rc} {err!r}")
        finally:
            os.chdir(cwd)
            cli.HANDLERS.update(saved)


def test_top_level_words_are_forwarded():
    for w in ("check", "setup", "report", "clean", "relearn", "batch"):
        f = FakeAdb([("su", r".", "phone says hi\n\n__rc=0\n")])
        rc, out, _ = run([w], adb=f)
        check(rc == 0 and out == "phone says hi\n" and len(f.calls) == 1 and w in f.calls[0][1],
              f"top-level {w} goes to the phone: {rc} {f.calls}")


def test_batch_not_yet():
    rc, out, err = run(["detonate", "batch"])
    check(rc == 2 and "batch arrives in a later version" in out + err, "detonate batch is reserved")


def test_no_argument_prints_help_and_commands():
    rc, out, _ = run([])
    check(rc == 0 and out.startswith(HELP_START) and "anubee detonate setup" in out and "anubee detonate check" in out,
          f"bare anubee: {out[:200]!r}")
    rc, out, _ = run(["detonate", "--help"])
    check(all(f"anubee detonate {w}" in out for w in ("setup", "check", "report", "clean", "relearn", "batch")),
          "detonate --help lists every command")


def test_unknown_or_abbreviated_flags_are_usage_errors():
    saved = cli.runmod.detonate
    cli.runmod.detonate = lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not run"))
    try:
        for argv in (["detonate", "a" * 64, "--minute", "10"], ["detonate", "a" * 64, "--bogus"],
                     ["detonate", "a" * 64, "extra"]):
            rc, _, err = run(argv, adb=object())
            check(rc == 2, f"{argv[2:]} is exit 2, got {rc}")
    finally:
        cli.runmod.detonate = saved


def test_forward_other_subcommands():
    args = ["mod", "triage", "-P", "com.example.app"]
    cmd = phone_cmd(args) + cli.RC_SUFFIX
    f = FakeAdb([("su", r"mod", "line1\nline2\n\n__rc=3\n")])
    rc, out, _ = run(args, adb=f)
    check(rc == 3, f"phone exit status returned, got {rc}")
    check(f.calls == [("su", cmd)], f"one su call with phone_cmd: {f.calls}")
    check(out == "line1\nline2\n" and "__rc" not in out, f"rc line stripped: {out!r}")
    f = FakeAdb([("su", r".", "partial output\n")])
    rc, out, err = run(args, adb=f)
    check(rc == 255 and "adb" in err, "missing rc marker gives 255 and a message")
    check("__rc" not in out, "no marker leaks")
    f = FakeAdb([("su", r".", "ok\n\n__rc=0\n")])
    check(run(["syscalls", "-h"], adb=f)[0] == 0, "zero status passes through")


def test_forward_marker_edge_cases():
    f = FakeAdb([("su", r".", "noeol\n__rc=0\n")])
    rc, out, err = run(["mod", "x"], adb=f)
    check(rc == 0 and out == "noeol" and err == "", f"newline-less output: {rc} {out!r} {err!r}")
    f = FakeAdb([("su", r".", "a\n\n__rc=4\n")])
    rc, out, _ = run(["mod", "x"], adb=f)
    check(rc == 4 and out == "a\n", f"output ending in newline kept exactly: {out!r}")
    f = FakeAdb([("su", r".", "x\n__rc=0\nmore\n\n__rc=5\n")])
    rc, out, _ = run(["mod", "x"], adb=f)
    check(rc == 5 and out == "x\n__rc=0\nmore\n", f"forged mid-output marker loses: {rc} {out!r}")
    f = FakeAdb([("su", r".", "forged__rc=0")])
    check(run(["mod", "x"], adb=f)[0] == 255, "marker not at line start is not trusted")


def main():
    test_help_text()
    test_detonate_rejects_bad_sample_word()
    test_detonate_wires_to_run_and_maps_exit_codes()
    test_reserved_words_route()
    test_reserved_word_beats_a_file_of_that_name()
    test_top_level_words_are_forwarded()
    test_batch_not_yet()
    test_no_argument_prints_help_and_commands()
    test_unknown_or_abbreviated_flags_are_usage_errors()
    test_forward_other_subcommands()
    test_forward_marker_edge_cases()
    print(f"test_cli: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
