"""The single adb seam: every phone interaction on the computer side goes through Adb."""
import io
import subprocess
import sys
from pathlib import Path
from typing import IO

ANUBEE_ON_PHONE = "/data/local/tmp/anubee"


def sh_quote(s: str) -> str:
    """Single-quote s for Android's /system/bin/sh (mksh) and POSIX sh."""
    return "'" + s.replace("'", "'\\''") + "'"


def phone_cmd(args: list[str], anubee: str = ANUBEE_ON_PHONE) -> str:
    """The command string that runs the on-phone anubee with args, every arg quoted."""
    return " ".join([sh_quote(anubee)] + [sh_quote(a) for a in args])


class AdbTimeout(Exception):
    """An adb call ran past its timeout; the adb child was killed."""


def _text(b: bytes) -> str:
    return b.decode("utf-8", "replace").replace("\r", "")


def _has_fileno(stream) -> bool:
    try:
        stream.fileno()
        return True
    except (AttributeError, io.UnsupportedOperation):
        return False


class Adb:
    def __init__(self, serial: str | None = None, runner=subprocess.run, timeout: float = 120,
                 long_timeout: float = 900):
        self.serial = serial
        self.runner = runner
        self.timeout = timeout
        self.long_timeout = long_timeout
        self.last_error = ""

    def _argv(self, *rest: str) -> list[str]:
        return ["adb"] + (["-s", self.serial] if self.serial else []) + list(rest)

    def _run(self, *rest: str, timeout=None, long=False, **kw):
        if "input" not in kw:
            kw.setdefault("stdin", subprocess.DEVNULL)
        kw.setdefault("stdout", subprocess.PIPE)
        kw.setdefault("stderr", subprocess.STDOUT)
        t = timeout if timeout is not None else (self.long_timeout if long else self.timeout)
        try:   # subprocess.run kills the adb child before raising
            return self.runner(self._argv(*rest), timeout=t, **kw)
        except subprocess.TimeoutExpired:
            raise AdbTimeout(f"adb {rest[0]} timed out after {t}s")

    def shell(self, cmd: str, timeout=None) -> str:
        return _text(self._run("shell", cmd, timeout=timeout).stdout)

    def su(self, cmd: str, timeout=None) -> str:
        return self.shell("su -c " + sh_quote(cmd), timeout=timeout)

    def _stream(self, verb: str, cmd: str, timeout=None, sink=None, **kw) -> int:
        """exec-in/exec-out: adb's stderr is captured, never mixed into the data stream."""
        r = self._run(verb, cmd, stderr=subprocess.PIPE, timeout=timeout, long=True, **kw)
        if sink is not None and r.stdout:
            sink.write(r.stdout)
        self.last_error = _text(r.stderr or b"").strip()
        if r.returncode != 0:
            print(f"adb {verb} failed (status {r.returncode}): {self.last_error}", file=sys.stderr)
        return r.returncode

    def exec_in(self, cmd: str, data: IO[bytes], timeout=None) -> int:
        if _has_fileno(data):
            return self._stream("exec-in", cmd, timeout=timeout, stdin=data)
        return self._stream("exec-in", cmd, timeout=timeout, input=data.read())

    def exec_out(self, cmd: str, sink: IO[bytes], timeout=None) -> int:
        if _has_fileno(sink):
            return self._stream("exec-out", cmd, timeout=timeout, stdout=sink)
        return self._stream("exec-out", cmd, timeout=timeout, sink=sink, stdout=subprocess.PIPE)

    def pull(self, remote: str, local: Path, timeout=None) -> bool:
        return self._run("pull", remote, str(local), timeout=timeout, long=True).returncode == 0

    def state(self) -> str:
        r = self._run("get-state")
        return _text(r.stdout).strip() if r.returncode == 0 else "unknown"
