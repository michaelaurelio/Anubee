#!/usr/bin/env python3
# Self-asserting tests for the preflight safety gate (anubee detonate check).
# Run: python3 tools/detonate/test_preflight.py  (no pytest dependency)
# Never touches adb, powershell or a real fakenet: FakeAdb + a fake host only.
import contextlib
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "testdata"))
from anubee_host import preflight  # noqa: E402
from anubee_host.config import LabConfig  # noqa: E402
from fakeadb import FakeAdb  # noqa: E402

preflight._sleep = lambda s: None
preflight.SETTLE = 0

checks = 0
failures = 0
SECRET = "s3cr3t-Pass'word"


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


def cap(name):
    with open(os.path.join(HERE, "testdata", name)) as f:
        return f.read()


class FakeHost:
    def __init__(self, hotspot=True, fakenet=True, marker_seen=True, mode="windows"):
        self.hotspot, self.fakenet, self.marker_seen = hotspot, fakenet, marker_seen
        self.started = []
        self.markers = []

    def hotspot_up(self):
        return self.hotspot

    def start_hotspot(self):
        self.started.append("hotspot")
        self.hotspot = True

    def fakenet_up(self):
        return self.fakenet

    def start_fakenet(self):
        self.started.append("fakenet")
        self.fakenet = True

    def fakenet_contains(self, marker):
        self.markers.append(marker)
        return self.marker_seen


def cfg(**kw):
    base = dict(ssid="labnet", hotspot_mode="windows", anubee_path="/data/local/tmp/anubee")
    base.update(kw)
    return LabConfig(**base)


GREEN = {
    "state": ("state", "", "device"),
    "root": ("su", r"^id -u$", "0\n"),
    "user": ("shell", r"dumpsys user", cap("dumpsys_user_unlocked.txt")),
    "sim": ("shell", r"getprop gsm\.sim\.state", "ABSENT\n"),
    "mobile": ("shell", r"settings get global mobile_data", "0\n"),
    "bt": ("shell", r"settings get global bluetooth_on", "0\n"),
    "teth": ("shell", r"dumpsys tethering", cap("dumpsys_tethering_idle.txt")),
    "wifi": ("shell", r"dumpsys wifi", cap("dumpsys_wifi_on_lab.txt")),
    "offflag": ("su", r"test -e \S*/off", ""),
    "jail": ("su", r"lab-net\.sh check", "JAIL_OK\n"),
    "probe": ("shell", r"nc 93\.184\.216\.34 80", ""),
    "ping": ("shell", r"ping -c1 -W2 1\.1\.1\.1", ""),
    "anubee": ("su", r"test -x", "ANUBEE_OK\n"),
}


def adb_with(**over):
    d = dict(GREEN)
    d.update(over)
    return FakeAdb(list(d.values()))


def run(adb, host=None, c=None, secret=None):
    host = host or FakeHost()
    preflight.read_secret = lambda name, dir=None: secret
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = preflight.check_main(adb, c or cfg(), host)
    return rc, out.getvalue(), err.getvalue()


def run_list(adb, host=None, c=None, secret=None):
    preflight.read_secret = lambda name, dir=None: secret
    return preflight.run_checks(adb, c or cfg(), host or FakeHost())


def failed(checks_):
    return [c for c in checks_ if not c.ok and not c.skip]


def test_sim_parser():
    check(not preflight.sim_present(preflight.sim_states("ABSENT")), "ABSENT -> absent")
    check(not preflight.sim_present(preflight.sim_states("ABSENT,ABSENT")), "ABSENT,ABSENT -> absent")
    check(not preflight.sim_present(preflight.sim_states(" absent , ABSENT\r\n")), "case/space tolerant")
    check(preflight.sim_present(preflight.sim_states("READY")), "READY -> present")
    check(preflight.sim_present(preflight.sim_states("ABSENT,LOADED")), "ABSENT,LOADED -> present")
    check(preflight.sim_present(preflight.sim_states("")), "empty -> present (fail closed)")
    check(preflight.sim_present(preflight.sim_states("what")), "garbage -> present")


def test_wifi_and_tethering_parsers():
    check(preflight.wifi_ssid(cap("dumpsys_wifi_on_lab.txt")) == "labnet", "ssid parsed (BSSID not confused)")
    check(preflight.wifi_ssid(cap("dumpsys_wifi_disconnected.txt")) is None, "unknown ssid -> None")
    check(preflight.wifi_ssid("") is None and preflight.wifi_ssid("junk") is None, "garbage -> None")
    check(not preflight.tethering_active(cap("dumpsys_tethering_idle.txt")), "idle tethering")
    check(preflight.tethering_active(cap("dumpsys_tethering_usb.txt")), "usb tethering active")
    check(preflight.tethering_active(cap("dumpsys_tethering_localonly.txt")), "local-only hotspot active")
    check(preflight.tethering_active(cap("dumpsys_tethering_garbage.txt")), "unparseable -> active (fail closed)")
    check(preflight.tethering_active(""), "empty -> active (fail closed)")


def test_all_green():
    host = FakeHost()
    rc, out, err = run(adb_with(), host)
    check(rc == 0, f"all green exits 0, got {rc}\n{out}")
    lines = [l for l in out.splitlines() if l.startswith("[")]
    check(len(lines) == len(run_list(adb_with())) and all(l.startswith("[ok]") for l in lines),
          f"every check printed [ok]: {lines}")
    check("passed" in out.splitlines()[-1] or "ok" in out.splitlines()[-1].lower(), "summary line")
    check(len(host.markers) == 1 and host.markers[0].endswith(".example"), f"marker is a .example host: {host.markers}")


def test_refuses_sim():
    for v in ("READY\n", "", "ABSENT,LOADED"):
        rc, out, _ = run(adb_with(sim=("shell", r"getprop gsm\.sim\.state", v)))
        check(rc != 0 and "[FAIL] sim" in out, f"sim {v!r} refused: {out}")


def test_refuses_mobile_data():
    for v in ("1\n", "2", "on", "garbage"):
        rc, out, _ = run(adb_with(mobile=("shell", r"settings get global mobile_data", v)))
        check(rc != 0 and "[FAIL] mobile_data" in out, f"mobile_data {v!r} refused")
    for v in ("0\n", "null\n"):
        rc, _, _ = run(adb_with(mobile=("shell", r"settings get global mobile_data", v)))
        check(rc == 0, f"mobile_data {v!r} accepted")


def test_refuses_bluetooth():
    for v in ("1\n", "yes", "2"):
        rc, out, _ = run(adb_with(bt=("shell", r"settings get global bluetooth_on", v)))
        check(rc != 0 and "[FAIL] bluetooth" in out, f"bluetooth {v!r} refused")
    rc, _, _ = run(adb_with(bt=("shell", r"settings get global bluetooth_on", "null\n")))
    check(rc == 0, "bluetooth null accepted")


def test_refuses_tethering():
    for n in ("dumpsys_tethering_usb.txt", "dumpsys_tethering_localonly.txt", "dumpsys_tethering_garbage.txt"):
        rc, out, _ = run(adb_with(teth=("shell", r"dumpsys tethering", cap(n))))
        check(rc != 0 and "[FAIL] tethering" in out, f"{n} refused")


def test_refuses_locked():
    rc, out, _ = run(adb_with(user=("shell", r"dumpsys user", cap("dumpsys_user_locked.txt"))))
    check(rc != 0 and "[FAIL] unlocked" in out, "user 0 locked refused even if another user is unlocked")


def test_hotspot_modes():
    host = FakeHost(hotspot=False)
    rc, out, _ = run(adb_with(), host)
    check(rc == 0 and host.started == ["hotspot"], f"windows: hotspot started when down: {host.started}")
    host = FakeHost(hotspot=False)
    host.start_hotspot = lambda: host.started.append("hotspot")   # start does not help
    rc, out, _ = run(adb_with(), host)
    check(rc != 0 and "[FAIL] hotspot" in out, "hotspot still down after start is fatal")
    host = FakeHost(hotspot=False)
    rc, out, _ = run(adb_with(), host, cfg(hotspot_mode="router"))
    check(rc == 0 and "[skip] hotspot" in out and host.started == [], f"router: skipped, non-fatal:\n{out}")
    host = FakeHost(fakenet=False)
    rc, out, _ = run(adb_with(), host)
    check(rc == 0 and host.started == ["fakenet"], "fakenet started when down")
    host = FakeHost(fakenet=False)
    host.start_fakenet = lambda: None
    rc, out, _ = run(adb_with(), host)
    check(rc != 0 and "[FAIL] fakenet" in out, "fakenet still down is fatal")


def test_host_errors_fail_closed():
    host = FakeHost(hotspot=False)

    def boom():
        raise OSError("powershell exploded")
    host.start_hotspot = boom
    rc, out, _ = run(adb_with(), host)
    check(rc != 0 and "[FAIL] hotspot" in out, "host exception is a failed check, not a crash")


def test_refuses_wrong_ssid_without_lab_credentials():
    other = ("shell", r"dumpsys wifi", cap("dumpsys_wifi_other.txt"))
    adb = adb_with(wifi=other)
    rc, out, _ = run(adb, secret=None)
    check(rc != 0 and "[FAIL] wifi" in out, "wrong ssid fatal")
    check(not any("connect-network" in c for _, c in adb.calls), "no connect attempt without a credential")
    adb = adb_with(wifi=("shell", r"dumpsys wifi", cap("dumpsys_wifi_disconnected.txt")))
    rc, _, _ = run(adb, secret=None)
    check(rc != 0, "disconnected is fatal")


def test_wrong_ssid_with_credential_one_attempt_never_leaks():
    joined = [False]

    def wifi(cmd):
        return cap("dumpsys_wifi_on_lab.txt") if joined[0] else cap("dumpsys_wifi_other.txt")

    def connect(cmd):
        joined[0] = True
        return "Connection initiated\n"
    adb = adb_with(wifi=("shell", r"dumpsys wifi", wifi))
    adb.add("su", r"cmd wifi connect-network", connect)
    rc, out, err = run(adb, secret=SECRET)
    conns = [c for _, c in adb.calls if "connect-network" in c]
    check(rc == 0 and len(conns) == 1, f"one reconnect attempt then green: rc={rc} {conns}")
    check("'s3cr3t-Pass'\\''word'" in conns[0], f"credential quoted via sh_quote: {conns}")
    check(SECRET not in out + err and "s3cr3t" not in out + err, "credential never printed")
    # failing reconnect: still one attempt, still no leak
    adb = adb_with(wifi=("shell", r"dumpsys wifi", cap("dumpsys_wifi_other.txt")))
    adb.add("su", r"cmd wifi connect-network", f"failed: bad password {SECRET}\n")
    rc, out, err = run(adb, secret=SECRET)
    conns = [c for _, c in adb.calls if "connect-network" in c]
    check(rc != 0 and len(conns) == 1, "failed reconnect fatal, single attempt")
    check("s3cr3t" not in out + err, f"credential redacted from output on failure: {out}{err}")
    # outside the one connect call the credential is in no recorded call
    others = [c for _, c in adb.calls if "connect-network" not in c]
    check(not any("s3cr3t" in c for c in others), "credential only ever in the connect call")


def test_refuses_when_jail_off_flag_set():
    adb = adb_with(offflag=("su", r"test -e \S*/off", "OFF\n"))
    rc, out, _ = run(adb)
    check(rc != 0 and "[FAIL] jail" in out and "anubee detonate setup" in out, f"off flag refused:\n{out}")
    check(not any(" on" in c.split("lab-net.sh")[-1][:4] or "rm " in c for _, c in adb.calls),
          "preflight never removes the flag or applies the jail")
    check(not any("nc 93" in c or "ping" in c for _, c in adb.calls), "no active probe when the jail is not verified")


def test_refuses_when_jail_check_fails():
    adb = adb_with(jail=("su", r"lab-net\.sh check", ""))
    rc, out, _ = run(adb)
    check(rc != 0 and "[FAIL] jail" in out, "jail check failure fatal")
    check(not any("ping" in c for _, c in adb.calls), "no ping when the jail is broken")


def test_leak_probe():
    rc, out, _ = run(adb_with(ping=("shell", r"ping -c1 -W2 1\.1\.1\.1", "LEAK\n")))
    check(rc != 0 and "[FAIL] leak probe: ping" in out, "ping escaping is fatal")
    rc, out, _ = run(adb_with(), FakeHost(marker_seen=False))
    check(rc != 0 and "[FAIL] leak probe: fakenet" in out, "marker not in fakenet log is fatal")
    adb = adb_with()
    host = FakeHost()
    run(adb, host)
    probe = [c for _, c in adb.calls if "nc 93.184.216.34 80" in c][0]
    check("'" + host.markers[0] + "'" in probe, f"marker passed as one quoted argv: {probe}")
    check(host.markers[0] != "" and host.markers[0].endswith(".example"), "random .example marker")
    h2 = FakeHost()
    run(adb_with(), h2)
    check(h2.markers[0] != host.markers[0], "marker is random per run")


def test_anubee_missing():
    rc, out, _ = run(adb_with(anubee=("su", r"test -x", "")))
    check(rc != 0 and "[FAIL] anubee" in out, "missing anubee fatal")


def test_stops_at_first_adb_failure():
    adb = adb_with(state=("state", "", "offline"))
    rc, out, _ = run(adb)
    check(rc != 0 and "[FAIL] adb" in out, "adb offline fatal")
    check(adb.calls == [("state", "")], f"no adb call after the state failure: {adb.calls}")
    adb = adb_with(root=("su", r"^id -u$", "uid=2000\n"))
    rc, out, _ = run(adb)
    check(rc != 0 and "[FAIL] root" in out, "no root fatal")
    check(len(adb.calls) == 2, f"nothing after the root failure: {adb.calls}")
    adb = adb_with(root=("su", r"^id -u$", ""))
    rc, _, _ = run(adb)
    check(rc != 0 and len(adb.calls) == 2, "empty root output (adb died) stops too")


def test_windows_host_commands():
    from anubee_host.preflight import WindowsHost
    seen = []

    class R:
        def __init__(self, out="", rc=0):
            self.stdout, self.returncode = out.encode(), rc

    def runner(argv, **kw):
        seen.append(argv)
        if argv[0] == "wslpath":
            return R(argv[-1].replace("/", "\\") + "\n")
        return R("up\n192.168.137.1\n")
    h = WindowsHost(cfg(python_win="/mnt/c/Python/python.exe", fakenet_log="/nonexistent/f.jsonl"), runner=runner)
    check(h.hotspot_up() is True, "hotspot_up parses output")
    check(h.fakenet_up() is True, "fakenet_up parses output")
    h.start_fakenet()
    ps = [a for a in seen if a[0] == "powershell.exe"]
    check(ps and all("-NoProfile" in a for a in ps), "powershell with -NoProfile")
    check(any("Start-Process" in " ".join(a) and "192.168.137.1" in " ".join(a) for a in ps), "fakenet started detached")
    bad = WindowsHost(cfg(lab_ip="1.2.3.4; calc"), runner=runner)
    try:
        bad.hotspot_up()
        check(False, "non-IP lab_ip must be refused")
    except ValueError:
        check(True, "non-IP lab_ip refused")
    check(h.fakenet_contains("x.example") is False, "missing log -> marker not found")


def main():
    test_sim_parser()
    test_wifi_and_tethering_parsers()
    test_all_green()
    test_refuses_sim()
    test_refuses_mobile_data()
    test_refuses_bluetooth()
    test_refuses_tethering()
    test_refuses_locked()
    test_hotspot_modes()
    test_host_errors_fail_closed()
    test_refuses_wrong_ssid_without_lab_credentials()
    test_wrong_ssid_with_credential_one_attempt_never_leaks()
    test_refuses_when_jail_off_flag_set()
    test_refuses_when_jail_check_fails()
    test_leak_probe()
    test_anubee_missing()
    test_stops_at_first_adb_failure()
    test_windows_host_commands()
    print(f"test_preflight: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
