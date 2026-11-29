#!/usr/bin/env python3
# Self-asserting tests for the phone network jail scripts (run with sh against shims).
# Run: python3 tools/detonate/test_jail.py  (no pytest dependency)
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# run everything from a temp copy: exec from the repo checkout can be slow (e.g. a mounted drive)
_TMP = tempfile.TemporaryDirectory()
SHIM = os.path.join(_TMP.name, "shim")
shutil.copytree(os.path.join(HERE, "testdata", "shim"), SHIM)
NET = os.path.join(HERE, "phone", "lab-net.sh")
BOOT = os.path.join(_TMP.name, "lab-net-boot.sh")
shutil.copy(os.path.join(HERE, "phone", "lab-net-boot.sh"), BOOT)
BOOT_ID = "boot-A"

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
        self.bootid = os.path.join(self._t.name, "boot_id")
        with open(self.bootid, "w") as f:
            f.write(BOOT_ID + "\n")
        if conf is not None:
            with open(os.path.join(self.dir, "lab.conf"), "w") as f:
                f.write(conf)
        self.path = path or (SHIM + os.pathsep + os.environ["PATH"])

    def env(self, **extra):
        e = dict(os.environ, PATH=self.path, LAB_DIR=self.dir,
                 SHIM_STATE=self.state, SHIM_LOG=self.log, LAB_BOOT_ID_FILE=self.bootid)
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
    check("iptables -w 10 -I OUTPUT 1 ! -o lo -j ANUBEE_LAB_F\n" in log, "v4 filter jump at 1, all but lo")
    check("ip6tables -w 10 -I OUTPUT 1 ! -o lo -j ANUBEE_LAB_F6\n" in log, "v6 filter jump at 1, all but lo")
    check("-I OUTPUT 1 -o wlan0 -j ANUBEE_LAB_F" not in log, "no Wi-Fi-only filter jump")
    e.close()


def test_on_rule_set_and_order():
    e = Env()
    e.net("on")
    f4 = e.rules("iptables", "filter", "ANUBEE_LAB_F")
    check(f4 == [
        "-d 255.255.255.255/32 -o wlan0 -p udp -m udp --sport 68 --dport 67 -j RETURN",
        "-d 192.168.137.1/32 -o wlan0 -p udp -m udp --sport 68 --dport 67 -j RETURN",
        "-d 192.168.137.1/32 -o wlan0 -p udp -m udp --dport 5300 -j RETURN",
        "-d 192.168.137.1/32 -o wlan0 -p tcp -m multiport --dports 8080,8443 -j RETURN",
        "-p tcp -j REJECT --reject-with tcp-reset",
        "-j DROP"], f"v4 chain content: {f4}")
    check(e.rules("ip6tables", "filter", "ANUBEE_LAB_F6") ==
          [f"-d {d} -o wlan0 -p ipv6-icmp -m icmp6 --icmpv6-type {t} -j RETURN"
           for t in (133, 135, 136, 143) for d in ("fe80::/10", "ff02::/16")]
          + ["-j DROP"], "v6 chain: only RS/NS/NA/MLDv2 to link-local/ff02 on wlan0, then DROP")
    check(e.rules("iptables", "filter", "ANUBEE_LAB_FWD") == ["-j DROP"] and
          e.rules("ip6tables", "filter", "ANUBEE_LAB_FWD") == ["-j DROP"], "FWD chains hold only DROP")
    check(e.rules("iptables", "filter", "FORWARD") == ["-j ANUBEE_LAB_FWD"] and
          e.rules("ip6tables", "filter", "FORWARD") == ["-j ANUBEE_LAB_FWD"], "FORWARD jumps (v4, v6)")
    check(e.rules("iptables", "nat", "ANUBEE_LAB") == [
        "-p udp -m udp --dport 53 -j DNAT --to-destination 192.168.137.1:5300",
        "-p tcp -m tcp --dport 443 -j DNAT --to-destination 192.168.137.1:8443",
        "-p tcp -j DNAT --to-destination 192.168.137.1:8080"], "nat chain content")
    check(e.rules("iptables", "nat", "OUTPUT") == ["-o wlan0 -j ANUBEE_LAB"], "nat jump")
    log = e.logtext().splitlines()
    nat = next(i for i, l in enumerate(log) if "-t nat -I OUTPUT" in l)
    fj = max(i for i, l in enumerate(log) if "-I OUTPUT 1 ! -o lo" in l or "-I FORWARD 1" in l)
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
    check(len(rets) == 12, f"twelve RETURN rules (4 DHCP/fakenet + 8 ICMPv6): {rets}")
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
          "-P OUTPUT ACCEPT\n-A OUTPUT -p tcp -j ACCEPT\n-A OUTPUT ! -o lo -j ANUBEE_LAB_F\n-A OUTPUT ! -o lo -j ANUBEE_LAB_F6\n")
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
    check(len(e.rules("iptables", "filter", "ANUBEE_LAB_F")) == 6, "chain not duplicated on re-run")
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
    check(not any(" -F ANUBEE_LAB_F" in l for l in log), "filter chains never flushed (guard + refill instead)")
    e.close()


def test_fails_when_iptables_missing():
    with tempfile.TemporaryDirectory() as bindir:
        for tool in ("sh", "sed", "grep", "tr", "tail", "cut", "rm", "touch", "mkdir", "cat",
                     "date", "head", "wc", "dirname", "basename", "sleep", "kill"):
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
    for needle, what in (("DNAT", "nat"), ("--reject-with", "v4 filter"), ("133", "v6 filter"),
                         ("ANUBEE_LAB_FWD", "forward")):
        e = Env()
        r = e.net("on", SHIM_FAIL_MATCH=needle)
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


def pristine(e):
    e.net("on")
    check(e.net("check").returncode == 0, "pristine jail passes check")


def tamper(e, binary, table, chain, lines):
    with open(os.path.join(e.state, f"{binary}.{table}.{chain}"), "w") as f:
        f.write("".join(l + "\n" for l in lines))


def test_icmpv6_only_nd_and_mld_on_wifi():
    e = Env()
    e.net("on")
    f6 = e.rules("ip6tables", "filter", "ANUBEE_LAB_F6")
    check(all("--icmpv6-type" in l and "-o wlan0" in l and l.split()[1] in ("fe80::/10", "ff02::/16")
              for l in f6 if l.endswith("RETURN")),
          f"every v6 RETURN is typed, on wlan0 and link-local/ff02 only: {f6}")
    types = sorted({l.split("--icmpv6-type ")[1].split()[0] for l in f6 if "RETURN" in l})
    check(types == ["133", "135", "136", "143"], f"RS/NS/NA/MLDv2 only: {types}")
    check(f6[-1] == "-j DROP" and not any(l == "-p icmpv6 -j RETURN" for l in f6), "untyped icmpv6 not allowed")
    e.close()


def test_check_verifies_chain_contents():
    cases = {
        "emptied v4 chain": ("iptables", "ANUBEE_LAB_F", lambda r: []),
        "guard-only v4 chain": ("iptables", "ANUBEE_LAB_F", lambda r: ["-j DROP"]),
        "RETURN at rule 1": ("iptables", "ANUBEE_LAB_F", lambda r: ["-j RETURN"] + r),
        "v6 without DROP": ("ip6tables", "ANUBEE_LAB_F6", lambda r: r[:-1]),
        "v6 emptied": ("ip6tables", "ANUBEE_LAB_F6", lambda r: []),
        "FWD v4 emptied": ("iptables", "ANUBEE_LAB_FWD", lambda r: []),
        "FWD v6 with ACCEPT": ("ip6tables", "ANUBEE_LAB_FWD", lambda r: ["-j ACCEPT"] + r),
    }
    for what, (b, ch, fn) in cases.items():
        e = Env()
        pristine(e)
        tamper(e, b, "filter", ch, fn(e.rules(b, "filter", ch)))
        check(e.net("check").returncode == 1, f"check fails: {what}")
        e.close()
    # a real iptables adds -m udp, /32 and prints ICMPv6 as 58: normalised, still passes
    e = Env()
    pristine(e)
    out = open(os.path.join(e.state, "iptables.filter.ANUBEE_LAB_F")).read().replace("/32", "").replace(" -m udp", "")
    e.can("iptables", "filter", "ANUBEE_LAB_F", "-N ANUBEE_LAB_F\n" +
          "".join("-A ANUBEE_LAB_F " + l + "\n" for l in out.splitlines()))
    out6 = open(os.path.join(e.state, "ip6tables.filter.ANUBEE_LAB_F6")).read().replace("ipv6-icmp", "58")
    e.can("ip6tables", "filter", "ANUBEE_LAB_F6", "-N ANUBEE_LAB_F6\n" +
          "".join("-A ANUBEE_LAB_F6 " + l + "\n" for l in out6.splitlines()))
    check(e.net("check").returncode == 0, "check tolerates iptables -S normalisation")
    e.close()


def test_check_fails_when_v6_jump_not_first():
    e = Env()
    pristine(e)
    e.can("ip6tables", "filter", "OUTPUT",
          "-P OUTPUT ACCEPT\n-A OUTPUT -p tcp -j ACCEPT\n-A OUTPUT ! -o lo -j ANUBEE_LAB_F6\n")
    check(e.net("check").returncode == 1, "v6 jump second -> exit 1")
    e.close()


def test_check_fails_when_forward_jump_missing_or_second():
    for binary in ("iptables", "ip6tables"):
        e = Env()
        pristine(e)
        tamper(e, binary, "filter", "FORWARD", [])
        check(e.net("check").returncode == 1, f"{binary}: FORWARD jump missing -> 1")
        tamper(e, binary, "filter", "FORWARD", ["-j ACCEPT", "-j ANUBEE_LAB_FWD"])
        check(e.net("check").returncode == 1, f"{binary}: FORWARD jump second -> 1")
        e.close()


def test_every_call_uses_wait_flag():
    e = Env()
    e.net("on")
    e.net("check")
    e.net("status")
    e.net("off")
    calls = [l for l in e.logtext().splitlines() if l.startswith(("iptables ", "ip6tables "))]
    check(len(calls) > 20, "calls were logged")
    bad = [l for l in calls if l.split()[1:3] != ["-w", "10"]]
    check(not bad, f"every call has -w 10: {bad[:3]}")
    e.close()


def hold_lock(e, pid, boot=None):
    os.makedirs(os.path.join(e.dir, "lock"))
    if pid is not None:
        with open(os.path.join(e.dir, "lock", "pid"), "w") as f:
            f.write(str(pid))
        with open(os.path.join(e.dir, "lock", "boot"), "w") as f:
            f.write((boot or BOOT_ID) + "\n")


def test_lock_serialises_on_and_off():
    e = Env()
    hold_lock(e, os.getpid())  # live holder
    r = e.net("on", LAB_LOCK_WAIT="0")
    check(r.returncode != 0 and "lock" in r.stderr, f"on refuses while lock held: {r.stderr!r}")
    check(e.logtext() == "", "no iptables call while another holder runs")
    open(os.path.join(e.dir, "x"), "w").close()
    r = e.net("off", LAB_LOCK_WAIT="0")
    check(r.returncode != 0 and not os.path.exists(os.path.join(e.dir, "off")), "off blocked too, flag untouched")
    check(os.path.exists(os.path.join(e.dir, "lock")), "live holder's lock left alone")
    e.close()


def test_lock_stale_is_broken_and_released():
    dead = subprocess.Popen(["true"])
    dead.wait()
    e = Env()
    hold_lock(e, dead.pid)
    r = e.net("on", LAB_LOCK_WAIT="0")
    check(r.returncode == 0 and e.net("check").returncode == 0, f"dead holder's lock broken ({r.stderr!r})")
    check(not os.path.exists(os.path.join(e.dir, "lock")), "lock released after on")
    e.net("off")
    check(not os.path.exists(os.path.join(e.dir, "lock")), "lock released after off")
    e.close()
    e = Env()
    hold_lock(e, None)  # crashed between mkdir and pid write
    r = e.net("on", LAB_LOCK_WAIT="0")
    check(r.returncode == 0, "pid-less lock broken after the timeout")
    e.close()
    e = Env()
    hold_lock(e, None)
    e.net("on", SHIM_FAIL_MATCH="DNAT", LAB_LOCK_WAIT="0")
    check(not os.path.exists(os.path.join(e.dir, "lock")), "lock released even when on fails")
    e.close()


def test_watchdog_rechecks_flag_under_lock():
    e = Env()
    e.net("off")
    open(e.log, "w").close()
    r = e.run(os.path.join(e.dir, "lab-net.sh"), "reapply")  # as if the flag appeared after tick's pre-check
    check(r.returncode == 0 and "-I " not in e.logtext(), "reapply with flag set applies nothing")
    e.close()
    e = Env()
    hold_lock(e, os.getpid())
    r = e.run(os.path.join(e.dir, "lab-net.sh"), "reapply", LAB_LOCK_WAIT="0")
    check(r.returncode != 0 and "-I " not in e.logtext(), "reapply does not run while on/off holds the lock")
    e.close()
    e = Env()
    boot(e, SHIM_FAIL_MATCH="DNAT")
    check("FAILED" in open(os.path.join(e.dir, "watchdog.log")).read(), "failed reapply logged by the tick")
    e.close()


def test_off_writes_flag_while_holding_lock():
    e = Env()
    e.net("on")
    # a live holder blocks off, so the flag cannot appear outside the lock
    hold_lock(e, os.getpid())
    e.net("off", LAB_LOCK_WAIT="0")
    check(not os.path.exists(os.path.join(e.dir, "off")), "flag not written without the lock")
    e.close()


def test_lab_must_be_strict_dotted_quad():
    for bad in ("999.1.1.1", "1.2.3", "1.2.3.4.5", "0.0.0.0", "01.2.3.4", "1..2.3", "1.2.3.", ".1.2.3",
                "256.0.0.1", "a.b.c.d", "1.2.3.4/24"):
        e = Env(conf=f"LAB={bad}\n")
        r = e.net("on")
        check(r.returncode == 1 and e.logtext() == "", f"LAB={bad} refused, nothing applied")
        e.close()
    for good in ("10.9.9.1", "255.255.255.254", "192.168.0.10"):
        e = Env(conf=f"LAB={good}\n")
        check(e.net("on").returncode == 0, f"LAB={good} accepted")
        e.close()


def test_dhcp_rules_restricted():
    e = Env()
    e.net("on")
    dhcp = [l for l in e.rules("iptables", "filter", "ANUBEE_LAB_F") if "--sport 68" in l]
    check(len(dhcp) == 2 and sorted(l.split()[1] for l in dhcp) == ["192.168.137.1/32", "255.255.255.255/32"],
          f"DHCP RETURN only to broadcast and LAB: {dhcp}")
    e.close()


def test_header_documents_limits():
    txt = open(NET).read().split("\nLAB=")[0]
    check("AF_PACKET" in txt, "header notes AF_PACKET bypass")
    check("133/135/136/143" in txt, "header states the ICMPv6 types")


def test_lock_from_other_boot_is_stale():
    # lock survives a reboot and its pid got reused by a live process: kill -0 passes, boot id differs
    e = Env()
    hold_lock(e, os.getpid(), boot="boot-OLD")
    r = e.net("on", LAB_LOCK_WAIT="0")
    check(r.returncode == 0 and e.net("check").returncode == 0, f"on breaks a lock from another boot ({r.stderr!r})")
    e.close()


def test_boot_clears_lock_and_applies_jail():
    e = Env()
    hold_lock(e, os.getpid(), boot="boot-OLD")
    boot(e, LAB_LOCK_WAIT="0")
    check(e.net("check").returncode == 0, "boot path with a pre-reboot lock applies the jail")
    e.close()
    e = Env()
    hold_lock(e, os.getpid())  # same boot id, live pid: only the boot script's removal clears it
    boot(e, LAB_LOCK_WAIT="0")
    check(e.net("check").returncode == 0, "boot script removes the lock before its pass")
    e.close()


def test_boot_lock_reset_only_on_a_real_boot():
    e = Env()
    hold_lock(e, os.getpid())  # a live holder on a running phone (setup starting the watchdog)
    boot(e, LAB_LOCK_WAIT="0", LAB_NET_NO_RESET="1")
    check(os.path.isdir(os.path.join(e.dir, "lock")) and e.logtext() == "",
          "LAB_NET_NO_RESET=1: the live lock is left alone and nothing is applied under it")
    e.close()
    e = Env()
    hold_lock(e, os.getpid())
    boot(e, LAB_LOCK_WAIT="0")
    check(e.net("check").returncode == 0, "without it the boot script still clears the lock")
    e.close()


def test_live_holder_is_waited_for():
    import time
    e = Env()
    hold_lock(e, os.getpid())
    t = time.time()
    r = e.net("on", LAB_LOCK_WAIT="1")
    check(r.returncode != 0 and time.time() - t >= 1, "waits LAB_LOCK_WAIT seconds before giving up")
    e.close()


def test_break_lock_only_if_pid_unchanged():
    snippet = ". %s/lab-net.sh nop >/dev/null 2>&1; break_lock %s"
    for read_pid, stays in (("4242", False), ("1111", True)):
        e2 = Env()
        hold_lock(e2, 4242)
        subprocess.run(["sh", "-c", snippet % (e2.dir, read_pid)], capture_output=True, text=True, env=e2.env())
        check(os.path.exists(os.path.join(e2.dir, "lock")) == stays,
              f"break_lock with pid read {read_pid} vs lock pid 4242: lock {'kept' if stays else 'removed'}")
        if not stays:
            check(not any(n.startswith("lock.stale") for n in os.listdir(e2.dir)), "no stale leftovers after a break")
        e2.close()


def _probe_calls(e):
    return [l for l in e.logtext().splitlines() if l.split(" ", 1)[0] in ("ping", "ping6", "nc")]


def _jail_snapshot(e):
    return [e.rules(b, t, c) for b, t, c in (("iptables", "filter", "OUTPUT"), ("ip6tables", "filter", "OUTPUT"),
                                             ("iptables", "nat", "OUTPUT"))]


def test_probe_refuses_without_jail():
    e = Env()
    r = e.net("probe")
    check(r.returncode == 1 and not _probe_calls(e), f"probe with no jail: rc 1, nothing sent ({r.returncode})")
    e.close()


def test_probe_no_uplink_sends_through_a_root_hole_then_closes_it():
    e = Env()
    e.net("on")
    before = _jail_snapshot(e)
    r = e.net("probe")
    calls = _probe_calls(e)
    check(r.returncode == 0 and "probe: no uplink" in r.stdout, f"unreachable -> rc 0 ({r.returncode} {r.stdout!r})")
    for want in ("ping ", "ping6 ", "nc -4 ", "nc -6 "):
        check(any(c.startswith(want) for c in calls), f"probe runs {want.strip()}: {calls}")
    check(calls and all("[holes=0]" not in c for c in calls), f"every probe goes out with the root hole open: {calls}")
    check(_jail_snapshot(e) == before, f"holes removed, jail exactly as before: {_jail_snapshot(e)}")
    check(e.net("check").returncode == 0, "jail check passes after the probe")
    holes = [l for l in e.logtext().splitlines() if "-I OUTPUT 1 -m owner --uid-owner 0" in l]
    check(holes and all(" -d 1.1.1.1 " in l or " -d 2606:4700:4700::1111 " in l for l in holes),
          f"holes are root-only to the two probe addresses: {holes}")
    e.close()


def test_probe_reachable_is_reported_and_closed():
    for reach in ("ping4", "nc4", "ping6", "nc6"):
        e = Env()
        e.net("on")
        before = _jail_snapshot(e)
        r = e.net("probe", SHIM_REACH=reach)
        check(r.returncode == 3 and "reachable" in r.stdout, f"{reach} answers -> rc 3 ({r.returncode} {r.stdout!r})")
        check(_jail_snapshot(e) == before, f"{reach}: holes removed")
        e.close()


def test_probe_hole_failure_is_an_error_not_a_pass():
    e = Env()
    e.net("on")
    before = _jail_snapshot(e)
    r = e.net("probe", SHIM_FAIL_MATCH="-p tcp --dport 443 -j ACCEPT")
    check(r.returncode == 1 and "no uplink" not in r.stdout and not _probe_calls(e),
          f"hole failure: rc 1, nothing sent ({r.returncode} {r.stdout!r})")
    check(_jail_snapshot(e) == before, "partial holes removed")
    e.close()


def test_probe_waits_for_the_lock():
    e = Env()
    e.net("on")
    hold_lock(e, os.getpid())
    r = e.net("probe", LAB_LOCK_WAIT="0")
    check(r.returncode == 1 and not _probe_calls(e), "probe never runs while another holder has the lock")
    e.close()


def test_no_function_shadows_an_mksh_alias():
    # Android's sh is mksh, which predefines these aliases; an alias wins over a function of the same
    # name, so a helper called `r` runs `fc -e -` on the phone (dash and busybox never show this)
    import re
    aliases = {"autoload", "functions", "hash", "history", "integer", "local", "login", "nameref", "nohup",
               "r", "source", "stop", "suspend", "type"}
    for script in (NET, BOOT):
        names = set(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\)", open(script).read(), re.M))
        check(not names & aliases, f"{os.path.basename(script)} defines no mksh alias name: {sorted(names & aliases)}")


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
