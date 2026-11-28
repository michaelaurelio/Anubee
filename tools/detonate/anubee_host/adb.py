"""The single adb seam: every phone interaction on the computer side goes through Adb."""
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


def _text(b: bytes) -> str:
    return b.decode("utf-8", "replace").replace("\r", "")


class Adb:
    def __init__(self, serial: str | None = None, runner=subprocess.run):
        self.serial = serial
        self.runner = runner
        self.last_error = ""

    def _argv(self, *rest: str) -> list[str]:
        return ["adb"] + (["-s", self.serial] if self.serial else []) + list(rest)

    def _run(self, *rest: str, **kw):
        kw.setdefault("stdin", subprocess.DEVNULL)
        kw.setdefault("stdout", subprocess.PIPE)
        kw.setdefault("stderr", subprocess.STDOUT)
        return self.runner(self._argv(*rest), **kw)

    def shell(self, cmd: str) -> str:
        return _text(self._run("shell", cmd).stdout)

    def su(self, cmd: str) -> str:
        return self.shell("su -c " + sh_quote(cmd))

    def _stream(self, verb: str, cmd: str, **kw) -> int:
        """exec-in/exec-out: adb's stderr is captured, never mixed into the data stream."""
        r = self._run(verb, cmd, stderr=subprocess.PIPE, **kw)
        self.last_error = _text(r.stderr or b"").strip()
        if r.returncode != 0:
            print(f"adb {verb} failed (status {r.returncode}): {self.last_error}", file=sys.stderr)
        return r.returncode

    def exec_in(self, cmd: str, data: IO[bytes]) -> int:
        return self._stream("exec-in", cmd, stdin=data)

    def exec_out(self, cmd: str, sink: IO[bytes]) -> int:
        return self._stream("exec-out", cmd, stdout=sink)

    def pull(self, remote: str, local: Path) -> bool:
        return self._run("pull", remote, str(local)).returncode == 0

    def state(self) -> str:
        r = self._run("get-state")
        return _text(r.stdout).strip() if r.returncode == 0 else "unknown"
