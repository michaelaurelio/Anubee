#!/usr/bin/env python3
# Self-asserting tests for anubee_host.adb and the FakeAdb double.
# Run: python3 tools/detonate/test_adb.py  (no pytest dependency)
import io
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "testdata"))
from anubee_host.adb import Adb, sh_quote, phone_cmd  # noqa: E402
from fakeadb import FakeAdb  # noqa: E402

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


class Runner:
    """Records subprocess.run-style calls and replies with a canned result."""
    def __init__(self, out=b"", rc=0, err=b""):
        self.calls, self.out, self.rc, self.err = [], out, rc, err

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if kw.get("stdout") not in (None, subprocess.PIPE) and hasattr(kw["stdout"], "write"):
            kw["stdout"].write(self.out)
            return subprocess.CompletedProcess(argv, self.rc, None, self.err)
        return subprocess.CompletedProcess(argv, self.rc, self.out, self.err)


def test_forward_quotes_hostile_args():
    args = ["mod", "triage", "-P", "a'b; rm -rf /", "$(id)"]
    with tempfile.TemporaryDirectory() as d:
        exe = os.path.join(d, "my anubee")      # a space: the path is quoted too
        with open(exe, "w") as f:
            f.write("#!/bin/sh\nprintf '%s\\n' \"$@\"\n")
        os.chmod(exe, 0o755)
        cmd = phone_cmd(args, anubee=exe)
        r = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    check(r.stdout.split("\n")[:-1] == args, f"hostile args survive sh unchanged: {r.stdout!r}")
    check(sh_quote("") == "''", "empty string is quoted")
    check(phone_cmd(["a"]) == "'/data/local/tmp/anubee' 'a'", f"default path quoted: {phone_cmd(['a'])}")


def test_adb_argv_and_stripping():
    r = Runner(out=b"a\r\nb\r\n")
    a = Adb(runner=r)
    check(a.shell("echo hi") == "a\nb\n", "CRs stripped")
    argv, kw = r.calls[0]
    check(argv == ["adb", "shell", "echo hi"], f"shell argv {argv}")
    check(kw.get("stdin") == subprocess.DEVNULL, "stdin is /dev/null")
    r = Runner(out=b"x")
    a = Adb(serial="S1", runner=r)
    a.su("id -u")
    argv, _ = r.calls[0]
    check(argv == ["adb", "-s", "S1", "shell", "su -c " + sh_quote("id -u")], f"su argv {argv}")


def test_exec_pull_state():
    r = Runner(rc=0)
    a = Adb(runner=r)
    src = io.BytesIO(b"payload")
    check(a.exec_in("tar x", src) == 0, "exec_in returns status")
    argv, kw = r.calls[0]
    check(argv == ["adb", "exec-in", "tar x"] and kw.get("input") == b"payload" and "stdin" not in kw, f"exec_in {argv}")
    r = Runner(out=b"data", rc=3)
    a = Adb(runner=r)
    sink = io.BytesIO()
    check(a.exec_out("tar c .", sink) == 3 and sink.getvalue() == b"data", "exec_out streams to sink")
    r = Runner(rc=0)
    check(Adb(runner=r).pull("/r", "/tmp/l") is True, "pull ok")
    check(r.calls[0][0] == ["adb", "pull", "/r", "/tmp/l"], "pull argv")
    check(Adb(runner=Runner(rc=1)).pull("/r", "/l") is False, "pull failure")
    check(Adb(runner=Runner(out=b"device\r\n")).state() == "device", "state parsed")
    check(Adb(runner=Runner(out=b"", rc=1)).state() == "unknown", "state unknown on failure")


def test_exec_stderr_kept_off_the_stream():
    for meth in ("exec_out", "exec_in"):
        r = Runner(out=b"DATA", rc=1, err=b"error: closed")
        a = Adb(runner=r)
        sink = io.BytesIO()
        saved, buf = sys.stderr, io.StringIO()
        sys.stderr = buf
        try:
            rc = a.exec_out("tar c", sink) if meth == "exec_out" else a.exec_in("tar x", io.BytesIO(b"z"))
        finally:
            sys.stderr = saved
        kw = r.calls[0][1]
        check(kw.get("stderr") == subprocess.PIPE, f"{meth}: stderr is a pipe")
        check(b"error: closed" not in sink.getvalue(), f"{meth}: stderr never reaches the sink")
        check(rc == 1 and "error: closed" in buf.getvalue(), f"{meth}: nonzero status reports adb's stderr")
        check("error: closed" in a.last_error, f"{meth}: last_error kept")
    r = Runner(out=b"ok", rc=0, err=b"warn")
    buf = io.StringIO()
    saved, sys.stderr = sys.stderr, buf
    try:
        Adb(runner=r).exec_out("x", io.BytesIO())
    finally:
        sys.stderr = saved
    check(buf.getvalue() == "", "no message when status is 0")


def test_timeouts():
    from anubee_host.adb import AdbTimeout
    r = Runner()
    a = Adb(runner=r)
    a.shell("x"); a.exec_in("x", io.BytesIO(b"")); a.exec_out("x", io.BytesIO()); a.pull("/r", "/l"); a.state()
    t = [kw.get("timeout") for _, kw in r.calls]
    check(t[0] == 120 and t[4] == 120 and t[1] > 120 and t[2] > 120 and t[3] > 120, f"default timeouts {t}")
    r = Runner()
    Adb(runner=r, timeout=5, long_timeout=50).shell("x")
    Adb(runner=r, timeout=5, long_timeout=50).pull("/r", "/l")
    check([kw["timeout"] for _, kw in r.calls] == [5, 50], "configurable")
    r = Runner()
    Adb(runner=r).shell("x", timeout=7)
    check(r.calls[0][1]["timeout"] == 7, "per-call override")

    def hang(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    for fn in (lambda a: a.shell("x"), lambda a: a.su("x"), lambda a: a.exec_in("x", io.BytesIO()),
               lambda a: a.exec_out("x", io.BytesIO()), lambda a: a.pull("/r", "/l")):
        try:
            fn(Adb(runner=hang))
            check(False, "timeout swallowed")
        except AdbTimeout:
            check(True, "")
    # real kill: a benign sleeping child is killed by the timeout, quickly
    import time
    t0 = time.time()
    try:
        Adb(runner=lambda argv, **kw: subprocess.run(["sleep", "30"], **kw), timeout=0.3).shell("x")
        check(False, "no timeout")
    except AdbTimeout:
        check(time.time() - t0 < 5, "child killed on timeout")


def test_fakeadb():
    f = FakeAdb([("su", r"^id", "uid=0\n"), ("pull", r"run\.jsonl", True)])
    check(f.su("id -u") == "uid=0\n", "scripted su reply")
    check(f.pull("/d/run.jsonl", "/t/x") is True, "scripted pull reply")
    check(f.calls == [("su", "id -u"), ("pull", "/d/run.jsonl -> /t/x")], "calls recorded")
    try:
        f.shell("whoami")
        check(False, "unscripted call should raise")
    except AssertionError as e:
        check("shell" in str(e) and "whoami" in str(e), "error names the call")
    f.add("exec_in", r"tar", 0)
    f.exec_in("tar x", io.BytesIO(b"zz"))
    check(f.exec_in_data == [b"zz"], "exec_in data captured")


def main():
    test_forward_quotes_hostile_args()
    test_adb_argv_and_stripping()
    test_exec_pull_state()
    test_exec_stderr_kept_off_the_stream()
    test_timeouts()
    test_fakeadb()
    print(f"test_adb: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
