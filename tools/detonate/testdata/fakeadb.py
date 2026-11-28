r"""FakeAdb: scripted stand-in for anubee_host.adb.Adb, used by every detonate test.

    fake = FakeAdb([
        ("su", r"getprop ro\.debuggable", "1\n"),
        ("pull", r"run\.jsonl", True),
        ("exec_in", r"tar x", 0),
        ("su", r"anubee mod", lambda cmd: "out\n__rc=3\n"),
    ])

A script entry is (method, regex, reply). The first entry whose method matches
and whose regex re.search-es the command (for pull: "remote -> local") is used;
entries are reusable. A reply may be a value or a callable taking the command.
Every call is recorded in .calls as (method, command). A call with no matching
entry raises AssertionError naming it.
"""
import io
import re


class FakeAdb:
    def __init__(self, script=()):
        self.script = list(script)
        self.calls = []
        self.exec_in_data = []   # bytes seen by exec_in, in order

    def add(self, method, regex, reply):
        self.script.append((method, regex, reply))

    def calls_of(self, method):
        return [c for m, c in self.calls if m == method]

    def _reply(self, method, key):
        self.calls.append((method, key))
        for m, rx, reply in self.script:
            if m == method and re.search(rx, key):
                return reply(key) if callable(reply) else reply
        raise AssertionError(f"FakeAdb: unscripted call {method}({key!r})")

    def shell(self, cmd):
        return self._reply("shell", cmd)

    def su(self, cmd):
        return self._reply("su", cmd)

    def exec_in(self, cmd, data):
        self.exec_in_data.append(data.read() if hasattr(data, "read") else bytes(data))
        return self._reply("exec_in", cmd)

    def exec_out(self, cmd, sink):
        r = self._reply("exec_out", cmd)
        if isinstance(r, tuple):          # (bytes written to sink, exit status)
            sink.write(r[0])
            return r[1]
        return r

    def pull(self, remote, local):
        return self._reply("pull", f"{remote} -> {local}")

    def state(self):
        return self._reply("state", "")
