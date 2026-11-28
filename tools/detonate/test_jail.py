#!/usr/bin/env python3
# Self-asserting tests for the phone network jail scripts (run with sh against shims).
# Run: python3 tools/detonate/test_jail.py  (no pytest dependency)
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SHIM = os.path.join(HERE, "testdata", "shim")
NET = os.path.join(HERE, "phone", "lab-net.sh")
BOOT = os.path.join(HERE, "phone", "lab-net-boot.sh")

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


class Env:
    """A temp LAB_DIR + shim state/log; scripts run with PATH=shim:$PATH."""

    def __init__(self, conf=None, path=None):
        self._t = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self._t.name, "lab")
        self.state = os.path.join(self._t.name, "state")
        self.log = os.path.join(self._t.name, "shim.log")
        os.makedirs(self.dir)
        os.makedirs(self.state)
        shutil.copy(NET, self.dir)
        if conf is not None:
            with open(os.path.join(self.dir, "lab.conf"), "w") as f:
                f.write(conf)
        self.path = path or (SHIM + os.pathsep + os.environ["PATH"])

    def env(self, **extra):
        e = dict(os.environ, PATH=self.path, LAB_DIR=self.dir,
                 SHIM_STATE=self.state, SHIM_LOG=self.log)
        e.update(extra)
        return e

    def run(self, script, *args, **extra):
        return subprocess.run(["sh", script, *args], capture_output=True, text=True,
                              env=self.env(**extra))

    def net(self, *args, **extra):
        return self.run(os.path.join(self.dir, "lab-net.sh"), *args, **extra)

    def logtext(self):
        return open(self.log).read() if os.path.exists(self.log) else ""

    def rules(self, binary, table, chain):
        p = os.path.join(self.state, f"{binary}.{table}.{chain}")
        return open(p).read().splitlines() if os.path.exists(p) else None

    def can(self, binary, table, chain, text):
        with open(os.path.join(self.state, f"canned.{binary}.{table}.{chain}"), "w") as f:
            f.write(text)

    def close(self):
        self._t.cleanup()


def test_on_covers_all_interfaces_but_lo():
    e = Env()
    r = e.net("on")
    log = e.logtext()
    check(r.returncode == 0, f"on exits 0 ({r.stderr})")
    check("iptables -I OUTPUT 1 ! -o lo -j ANUBEE_LAB_F\n" in log, "v4 filter jump at 1, all but lo")
    check("ip6tables -I OUTPUT 1 ! -o lo -j ANUBEE_LAB_F6\n" in log, "v6 filter jump at 1, all but lo")
    check("-I OUTPUT 1 -o wlan0 -j ANUBEE_LAB_F" not in log, "no Wi-Fi-only filter jump")
    e.close()


def test_on_rule_set_and_order():
    e = Env()
    e.net("on")
    f4 = e.rules("iptables", "filter", "ANUBEE_LAB_F")
    check(f4 == [
        "-o wlan0 -p udp --sport 68 --dport 67 -j RETURN",
        "-o wlan0 -d 192.168.137.1 -p udp --dport 5300 -j RETURN",
        "-o wlan0 -d 192.168.137.1 -p tcp -m multiport --dports 8080,8443 -j RETURN",
        "-p tcp -j REJECT --reject-with tcp-reset",
        "-j DROP"], f"v4 chain content: {f4}")
    check(e.rules("ip6tables", "filter", "ANUBEE_LAB_F6") ==
          ["-o wlan0 -p icmpv6 -j RETURN", "-j DROP"], "v6 chain content")
    check(e.rules("iptables", "nat", "ANUBEE_LAB") == [
        "-p udp --dport 53 -j DNAT --to-destination 192.168.137.1:5300",
        "-p tcp --dport 443 -j DNAT --to-destination 192.168.137.1:8443",
        "-p tcp -j DNAT --to-destination 192.168.137.1:8080"], "nat chain content")
    check(e.rules("iptables", "nat", "OUTPUT") == ["-o wlan0 -j ANUBEE_LAB"], "nat jump")
    log = e.logtext().splitlines()
    nat = next(i for i, l in enumerate(log) if "-t nat -I OUTPUT" in l)
    fj = max(i for i, l in enumerate(log) if "-I OUTPUT 1 ! -o lo" in l)
    check(fj < nat, "DNAT jump comes only after both filter jumps")
    check(min(i for i, l in enumerate(log) if "DNAT" in l) > fj, "no DNAT rule before filter jumps")
    check("settings put global captive_portal_https_url http://connectivitycheck.gstatic.com/generate_204"
          in e.logtext(), "captive portal setting kept")
    check("settings put global private_dns_mode off" in e.logtext(), "private dns setting kept")
    e.close()


def test_fakenet_allowed_only_on_wifi():
    e = Env()
    e.net("on")
    rets = [l for b, t, c in (("iptables", "filter", "ANUBEE_LAB_F"),
                              ("ip6tables", "filter", "ANUBEE_LAB_F6"))
            for l in e.rules(b, t, c) if l.endswith("-j RETURN")]
    check(len(rets) == 4, f"four RETURN rules: {rets}")
    check(all("-o wlan0" in l for l in rets), f"every RETURN carries -o wlan0: {rets}")
    e.close()


def test_reads_lab_conf():
    e = Env(conf="LAB=10.9.9.1\nIF=wlan1\n")
    r = e.net("on")
    nat = e.rules("iptables", "nat", "ANUBEE_LAB") or []
    check(r.returncode == 0 and len(nat) == 3 and all("--to-destination 10.9.9.1:" in l for l in nat),
          f"DNAT targets 10.9.9.1: {nat}")
    check(e.rules("iptables", "nat", "OUTPUT") == ["-o wlan1 -j ANUBEE_LAB"], "IF from conf")
    check(all("-o wlan1" in l for l in e.rules("iptables", "filter", "ANUBEE_LAB_F") if "RETURN" in l),
          "RETURN rules use conf IF")
    e.close()
    e = Env(conf="LAB=1.2.3.4; reboot\n")
    r = e.net("on")
    check(r.returncode != 0 and e.rules("iptables", "filter", "OUTPUT") is None, "bad conf value refused, nothing applied")
    e.close()


def test_check_fails_when_not_first():
    e = Env()
    e.net("on")
    check(e.net("check").returncode == 0, "check passes right after on")
    e.can("iptables", "filter", "OUTPUT",
          "-P OUTPUT ACCEPT\n-A OUTPUT -p tcp -j ACCEPT\n-A OUTPUT ! -o lo -j ANUBEE_LAB_F\n")
    check(e.net("check").returncode == 1, "jump second -> exit 1")
    e.close()
    e = Env()
    e.net("on")
    e.can("iptables", "filter", "OUTPUT", "-P OUTPUT ACCEPT\n-A OUTPUT -o wlan0 -j ANUBEE_LAB_F\n")
    check(e.net("check").returncode == 1, "old Wi-Fi-only form is not accepted")
    e.close()
    e = Env()
    check(e.net("check").returncode != 0, "check fails with no jail")
    e.close()


def test_on_is_idempotent_single_jump():
    e = Env()
    for _ in range(3):
        r = e.net("on")
        check(r.returncode == 0, "on exits 0 on re-run")
    check(e.rules("iptables", "filter", "OUTPUT").count("! -o lo -j ANUBEE_LAB_F") == 1, "exactly one v4 jump")
    check(e.rules("ip6tables", "filter", "OUTPUT").count("! -o lo -j ANUBEE_LAB_F6") == 1, "exactly one v6 jump")
    check(e.rules("iptables", "nat", "OUTPUT").count("-o wlan0 -j ANUBEE_LAB") == 1, "exactly one nat jump")
    check(len(e.rules("iptables", "filter", "ANUBEE_LAB_F")) == 5, "chain not duplicated on re-run")
    check(len(e.rules("iptables", "nat", "ANUBEE_LAB")) == 3, "nat chain not duplicated on re-run")
    check(e.net("check").returncode == 0, "check passes after re-runs")
    # a stray extra copy of the jump (e.g. pushed down by someone else) gets cleaned up
    out = e.rules("iptables", "filter", "OUTPUT")
    with open(os.path.join(e.state, "iptables.filter.OUTPUT"), "w") as f:
        f.write("\n".join(["-p tcp -j ACCEPT"] + out) + "\n")
    e.net("on")
    o = e.rules("iptables", "filter", "OUTPUT")
    check(o[0] == "! -o lo -j ANUBEE_LAB_F" and o.count("! -o lo -j ANUBEE_LAB_F") == 1,
          f"jump first and single after displacement: {o}")
    e.close()


def test_never_unjumped_while_rebuilding():
    # the jump must never be deleted before a replacement exists: after the first
    # on, no -D of a jump to a filter chain may appear in the log
    e = Env()
    e.net("on")
    open(e.log, "w").close()
    e.net("on")
    log = e.logtext().splitlines()
    first_ins = next(i for i, l in enumerate(log) if "-I OUTPUT 1 ! -o lo -j ANUBEE_LAB_F" in l)
    check(not any(" -D OUTPUT" in l for l in log[:first_ins]), "no OUTPUT jump deleted before the new one is inserted")
    # chain content: guard DROP inserted first, chain flush never used on filter chains
    check(not any(l.startswith("iptables -F ANUBEE_LAB_F") or l.startswith("ip6tables -F ANUBEE_LAB_F6")
                  for l in log), "filter chains never flushed (guard + refill instead)")
    e.close()


def test_fails_when_iptables_missing():
    with tempfile.TemporaryDirectory() as bindir:
        for tool in ("sh", "sed", "grep", "tr", "tail", "cut", "rm", "touch", "mkdir", "cat",
                     "date", "head", "wc", "dirname", "basename"):
            p = shutil.which(tool)
            if p:
                os.symlink(p, os.path.join(bindir, tool))
        os.symlink(os.path.join(SHIM, "settings"), os.path.join(bindir, "settings"))
        e = Env(path=bindir)
        r = e.net("on")
        check(r.returncode != 0, "on exits non-zero without iptables")
        check("not found" in r.stderr, f"says so: {r.stderr!r}")
        check("on" not in r.stdout.split(), "no success output")
        e.close()


def test_on_fails_when_a_rule_fails():
    for needle, what in (("-j DNAT", "nat"), ("--reject-with", "v4 filter"), ("icmpv6", "v6 filter")):
        e = Env()
        r = e.net("on", SHIM_FAIL_MATCH=needle.split()[-1])
        check(r.returncode != 0, f"{what} rule failure -> non-zero")
        check("FAILED" in r.stderr and r.stdout == "", f"{what}: reports failure, prints no status ({r.stdout!r})")
        e.close()
    e = Env()
    r = e.net("on", SHIM_FAIL_MATCH="DNAT")
    check(e.rules("iptables", "filter", "OUTPUT") == ["! -o lo -j ANUBEE_LAB_F"],
          "failed nat step leaves the filter jail in place")
    e.close()


def test_off_sets_flag_then_removes():
    e = Env()
    e.net("on")
    open(e.log, "w").close()
    r = e.net("off")
    check(r.returncode == 0, "off exits 0")
    check(os.path.exists(os.path.join(e.dir, "off")), "off flag exists")
    check(e.rules("iptables", "filter", "OUTPUT") == [] and e.rules("ip6tables", "filter", "OUTPUT") == [],
          "jumps removed")
    check(e.rules("iptables", "filter", "ANUBEE_LAB_F") is None, "chain removed")
    check("settings delete global captive_portal_https_url" in e.logtext(), "captive setting restored")
    e.net("on")
    check(not os.path.exists(os.path.join(e.dir, "off")), "on clears the flag")
    e.close()


def boot(e, **extra):
    return e.run(BOOT, LAB_NET_ONCE="1", **extra)


def test_off_sets_flag_and_watchdog_respects_it():
    e = Env()
    e.net("off")
    open(e.log, "w").close()
    r = boot(e)
    check(r.returncode == 0, "boot once exits 0")
    check("-I OUTPUT" not in e.logtext(), "flag present -> watchdog does not apply on")
    check(not os.path.exists(os.path.join(e.dir, "watchdog.log")), "nothing logged")
    e.close()


def test_watchdog_reapplies_when_broken():
    e = Env()
    r = boot(e)  # nothing applied yet, no flag
    check("-I OUTPUT 1 ! -o lo -j ANUBEE_LAB_F" in e.logtext(), "watchdog applies the jail")
    check("reapplied" in open(os.path.join(e.dir, "watchdog.log")).read(), "reapply logged")
    open(e.log, "w").close()
    boot(e)
    check("-I OUTPUT" not in e.logtext(), "healthy jail left alone")
    e.close()
    e = Env()
    boot(e, SHIM_FAIL_MATCH="DNAT")
    check("FAILED" in open(os.path.join(e.dir, "watchdog.log")).read(), "failed reapply is logged as failed")
    e.close()


def test_sh_syntax():
    for script in (NET, BOOT):
        check(subprocess.run(["sh", "-n", script]).returncode == 0, f"sh -n {os.path.basename(script)}")
        bb = shutil.which("busybox")
        if bb:
            check(subprocess.run([bb, "sh", "-n", script]).returncode == 0,
                  f"busybox sh -n {os.path.basename(script)}")


for name, fn in sorted(globals().items()):
    if name.startswith("test_") and callable(fn):
        fn()

print(f"{checks - failures}/{checks} checks passed")
sys.exit(1 if failures else 0)
