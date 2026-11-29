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
        self.started, self.stopped = [], []
        self.markers = []

    def hotspot_up(self):
        return self.hotspot

    def stop_hotspot(self):
        self.stopped.append("hotspot")
        self.hotspot = False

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
    "mobile": ("shell", r"settings list global", "airplane_mode_on=0\nmobile_data=0\nmobile_data1=0\nwifi_on=1\n"),
    "usb": ("shell", r"getprop sys\.usb\.config", "mtp,adb\n"),
    "route": ("shell", r"ip route get 1\.1\.1\.1", "1.1.1.1 via 192.168.137.1 dev wlan0 src 192.168.137.20 uid 0\n"),
    "bt": ("shell", r"settings get global bluetooth_on", "0\n"),
    "teth": ("shell", r"dumpsys tethering", cap("dumpsys_tethering_idle.txt")),
    "wifi": ("shell", r"dumpsys wifi", cap("dumpsys_wifi_on_lab.txt")),
    "offflag": ("su", r"test -e \S*/off", ""),
    "jail": ("su", r"lab-net\.sh check", "JAIL_OK\n"),
    "uplink": ("su", r"lab-net\.sh probe", "probe: no uplink\n__probe=0\n"),
    "probe": ("shell", r"nc 93\.184\.216\.34 80", ""),
    "ping": ("shell", r"ping -c1 -W2 1\.1\.1\.1", "BLOCKED\n"),
    "anubee": ("su", r"test -x", "ANUBEE_OK\n"),
}


def adb_with(**over):
    d = dict(GREEN)
    d.update(over)
    return FakeAdb(list(d.values()))


def run(adb, host=None, c=None):
    host = host or FakeHost()
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = preflight.check_main(adb, c or cfg(), host)
    return rc, out.getvalue(), err.getvalue()


def run_list(adb, host=None, c=None):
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
    a16_idle = "Tethering:\n  Tether state:\n    Upstream wanted: false\n    Current upstream interface(s): null\n"
    check(not preflight.tethering_active(a16_idle), "android 16 idle tethering")
    check(preflight.tethering_active(a16_idle.replace("null", "wlan0")), "android 16 non-null upstream -> active")
    check(preflight.tethering_active(cap("dumpsys_tethering_usb.txt")), "usb tethering active")
    check(preflight.tethering_active(cap("dumpsys_tethering_localonly.txt")), "local-only hotspot active")
    check(preflight.tethering_active(cap("dumpsys_tethering_garbage.txt")), "unparseable -> active (fail closed)")
    check(preflight.tethering_active(""), "empty -> active (fail closed)")
    masked = cap("dumpsys_tethering_idle.txt") + "  rndis0 - TetheredState\n"
    check(preflight.tethering_active(masked), "empty list cannot mask a TetheredState line")
    check(preflight.tethering_active(cap("dumpsys_tethering_idle.txt") + "  wlan1 - LocalHotspotState\n"),
          "LocalHotspotState line is active")
    check(preflight.usb_tethering("rndis,adb") and preflight.usb_tethering("ncm") and preflight.usb_tethering(""),
          "usb rndis/ncm/unreadable -> tethering")
    check(not preflight.usb_tethering("mtp,adb"), "usb mtp,adb is fine")
    check(preflight.mobile_data_on("mobile_data=0\nmobile_data1=1\n") is True, "mobile_data1=1 is on")
    check(preflight.mobile_data_on("mobile_data=\n") is True, "empty value is on")
    check(preflight.mobile_data_on("mobile_data=0\nmobile_data2=null\nother=1\n") is False, "0/null off")
    check(preflight.mobile_data_on("garbage") is None, "unparseable listing")
    check(preflight.route_dev("1.1.1.1 via 10.0.0.1 dev rmnet0 src 10.1.1.1") == "rmnet0", "route dev")
    check(preflight.route_dev("RTNETLINK answers: Network is unreachable") is None, "unreachable -> None")
    ssid_line = lambda s, st="COMPLETED": f'mWifiInfo SSID: "{s}", BSSID: 02:00:00:aa:bb:cc, Supplicant state: {st}, RSSI: -50\n'
    check(preflight.wifi_ssid(ssid_line("lab net")) == "lab net", "ssid with a space")
    check(preflight.wifi_ssid(ssid_line("l\u00e4b\u2603")) == "l\u00e4b\u2603", "unicode ssid")
    check(preflight.wifi_ssid(ssid_line('lab" net')) == 'lab" net' != "lab", "quote inside ssid is not truncated to lab")
    check(preflight.wifi_ssid(ssid_line("labnet", "ASSOCIATING")) is None, "not COMPLETED -> None")
    check(preflight.wifi_ssid('mWifiInfo SSID: <unknown ssid>, BSSID: <none>, Supplicant state: COMPLETED\n') is None,
          "unknown ssid -> None")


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


def mob(v):
    return ("shell", r"settings list global", v)


def test_refuses_mobile_data():
    for v in ("mobile_data=1\n", "mobile_data=0\nmobile_data1=1\n", "mobile_data=\n", "mobile_data=on\n", "garbage\n", ""):
        rc, out, _ = run(adb_with(mobile=mob(v)))
        check(rc != 0 and "[FAIL] mobile_data" in out, f"mobile_data listing {v!r} refused")
    for v in ("mobile_data=0\nmobile_data1=null\nx=1\n",):
        rc, _, _ = run(adb_with(mobile=mob(v)))
        check(rc == 0, f"mobile_data listing {v!r} accepted")


def test_refuses_usb_tethering():
    for v in ("rndis,adb\n", "ncm\n", ""):
        rc, out, _ = run(adb_with(usb=("shell", r"getprop sys\.usb\.config", v)))
        check(rc != 0 and "[FAIL] usb tethering" in out, f"usb config {v!r} refused")


def test_refuses_uplink_route():
    for v in ("1.1.1.1 dev rmnet0 table 1 src 10.2.3.4\n", "1.1.1.1 dev tun0 src 10.8.0.2\n", "", "garbage\n",
              "RTNETLINK answers: Network is unreachable\n"):
        rc, out, _ = run(adb_with(route=("shell", r"ip route get", v)))
        check(rc != 0 and "[FAIL] uplink route" in out, f"route {v!r} refused")


def test_refuses_bluetooth():
    for v in ("1\n", "yes", "2", "", "\n"):
        rc, out, _ = run(adb_with(bt=("shell", r"settings get global bluetooth_on", v)))
        check(rc != 0 and "[FAIL] bluetooth" in out, f"bluetooth {v!r} refused")
    rc, _, _ = run(adb_with(bt=("shell", r"settings get global bluetooth_on", "null\n")))
    check(rc == 0, "bluetooth null accepted")


def test_refuses_tethering():
    for n in ("dumpsys_tethering_usb.txt", "dumpsys_tethering_localonly.txt", "dumpsys_tethering_garbage.txt"):
        rc, out, _ = run(adb_with(teth=("shell", r"dumpsys tethering", cap(n))))
        check(rc != 0 and "[FAIL] tethering" in out, f"{n} refused")
    masked = cap("dumpsys_tethering_idle.txt") + "  rndis0 - TetheredState\n"
    rc, out, _ = run(adb_with(teth=("shell", r"dumpsys tethering", masked)))
    check(rc != 0 and "[FAIL] tethering" in out, "TetheredState line refused despite empty list")


def test_every_fatal_check_withholds_probes():
    cases = {
        "sim": ("sim", ("shell", r"getprop gsm\.sim\.state", "READY\n")),
        "mobile_data": ("mobile", mob("mobile_data1=1\n")),
        "bluetooth": ("bt", ("shell", r"settings get global bluetooth_on", "1\n")),
        "tethering": ("teth", ("shell", r"dumpsys tethering", cap("dumpsys_tethering_usb.txt"))),
        "usb tethering": ("usb", ("shell", r"getprop sys\.usb\.config", "rndis,adb\n")),
        "wifi": ("wifi", ("shell", r"dumpsys wifi", cap("dumpsys_wifi_other.txt"))),
        "uplink route": ("route", ("shell", r"ip route get", "1.1.1.1 dev rmnet0 src 10.0.0.2\n")),
    }
    for name, (key, entry) in cases.items():
        adb = adb_with(**{key: entry})
        rc, out, _ = run(adb)
        check(rc != 0 and f"[FAIL] {name}" in out, f"{name}: specific FAIL line")
        check(not any("nc " in c for _, c in adb.calls), f"{name}: no nc call")
        check(not any("ping" in c for _, c in adb.calls), f"{name}: no ping call")
        check("leak probe: not run" in out, f"{name}: probe-not-run line printed")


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
    rc, out, _ = run(adb_with(), host, cfg(hotspot_mode="router", router_attested=True))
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


def test_wrong_ssid_is_fatal_and_never_connects():
    import tempfile
    from anubee_host.config import store_secret
    other = ("shell", r"dumpsys wifi", cap("dumpsys_wifi_other.txt"))
    adb = adb_with(wifi=other)
    rc, out, _ = run(adb)
    check(rc != 0 and "phone is not on the lab Wi-Fi labnet; run anubee detonate setup" in out, f"message:\n{out}")
    check(not any("connect-network" in c for _, c in adb.calls), "no connect attempt")
    with tempfile.TemporaryDirectory() as d:
        store_secret("hotspot", SECRET, dir=d)
        adb = adb_with(wifi=other)
        rc, out, err = run(adb, c=cfg(profile_dir=d))
        check(rc != 0, "wrong ssid fatal even with a stored credential")
        check(not any("connect-network" in c for _, c in adb.calls), "no connect-network call with a stored credential")
        check("s3cr3t" not in out + err + str(adb.calls), "credential never read or printed")
    adb = adb_with(wifi=("shell", r"dumpsys wifi", cap("dumpsys_wifi_disconnected.txt")))
    rc, _, _ = run(adb)
    check(rc != 0, "disconnected is fatal")


def test_refuses_when_jail_off_flag_set():
    adb = adb_with(offflag=("su", r"test -e \S*/off", "OFF\n"))
    rc, out, _ = run(adb)
    check(rc != 0 and "[FAIL] jail" in out and "anubee detonate setup" in out, f"off flag refused:\n{out}")
    check(not any("rm " in c or "lab-net.sh on" in c or "lab-net.sh off" in c for _, c in adb.calls),
          "preflight never removes the flag or applies/removes the jail")
    check(not any("nc 93" in c or "ping" in c for _, c in adb.calls), "no active probe when the jail is not verified")


def test_refuses_when_jail_check_fails():
    adb = adb_with(jail=("su", r"lab-net\.sh check", ""))
    rc, out, _ = run(adb)
    check(rc != 0 and "[FAIL] jail" in out, "jail check failure fatal")
    check(not any("ping" in c for _, c in adb.calls), "no ping when the jail is broken")


def test_leak_probe():
    for v in ("LEAK\n", "", "garbage\n", "NO_PING\n"):
        rc, out, _ = run(adb_with(ping=("shell", r"ping -c1 -W2 1\.1\.1\.1", v)))
        check(rc != 0 and "[FAIL] leak probe: ping" in out, f"ping reply {v!r} is fatal (needs explicit BLOCKED)")
    rc, out, _ = run(adb_with(ping=("shell", r"ping -c1 -W2 1\.1\.1\.1", "NO_PING\n")))
    check("ping is missing" in out, "missing ping says so")
    rc, out, _ = run(adb_with(probe=("shell", r"nc 93\.184\.216\.34 80", "NO_NC\n")))
    check(rc != 0 and "nc is missing" in out, "missing nc says so")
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


def _uplink(reply):
    return ("su", r"lab-net\.sh probe", reply)


def test_no_uplink_is_proven_from_the_phone():
    rc, out, _ = run(adb_with())
    check(rc == 0 and "[ok] no uplink" in out, f"probe says nothing answered -> ok:\n{out}")
    for reply, why in (("probe: 1.1.1.1 ping reachable\n__probe=3\n", "reachable"),
                       ("lab-net: probe: could not open the probe holes\n__probe=1\n", "error"),
                       ("", "no reply"), ("probe: no uplink\n", "no exit status"),
                       ("probe: no uplink\n__probe=3\n", "mixed")):
        adb, host = adb_with(uplink=_uplink(reply)), FakeHost()
        rc, out, _ = run(adb, host)
        check(rc != 0 and "[FAIL] no uplink" in out, f"{why}: refused:\n{out}")
        check(not any("nc 93.184" in c or "ping -c1" in c for _, c in adb.calls), f"{why}: no leak probe after it")
    adb, host = adb_with(uplink=_uplink("probe: 1.1.1.1 tcp/443 reachable\n__probe=3\n")), FakeHost()
    rc, out, _ = run(adb, host)
    check(host.stopped == ["hotspot"] and "reaches the internet" in out and "1.1.1.1 tcp/443" in out,
          f"internet found: the hotspot is stopped and the reason shown: {host.stopped}\n{out}")


def test_no_uplink_probe_needs_the_jail():
    adb = adb_with(jail=("su", r"lab-net\.sh check", ""))
    rc, out, _ = run(adb)
    check(rc != 0 and not any("lab-net.sh probe" in c for _, c in adb.calls), "no probe holes without a verified jail")
    adb = adb_with(sim=("shell", r"getprop gsm\.sim\.state", "READY\n"))
    run(adb)
    check(not any("lab-net.sh probe" in c for _, c in adb.calls), "no probe while any fatal check failed")


def test_no_uplink_router_attestation():
    rc, out, _ = run(adb_with(), FakeHost(), cfg(hotspot_mode="router"))
    check(rc != 0 and "[FAIL] no uplink" in out, f"router without attestation is refused:\n{out}")
    att = cfg(hotspot_mode="router", router_attested=True, router_attested_at="2026-11-29T10:00:00")
    rc, out, _ = run(adb_with(), FakeHost(), att)
    check(rc == 0 and "[ok] no uplink" in out, f"attested router with a clean probe passes:\n{out}")
    host = FakeHost()
    rc, out, _ = run(adb_with(uplink=_uplink("probe: 1.1.1.1 ping reachable\n__probe=3\n")), host, att)
    check(rc != 0 and "[FAIL] no uplink" in out and host.stopped == [],
          f"the probe overrules the attestation (router is not ours to stop):\n{out}")


def test_guard_shows_host_value_errors_only():
    host = FakeHost(hotspot=False)

    def bad_ip():
        raise ValueError("python_win is not configured")
    host.start_fakenet = bad_ip
    host.fakenet = False
    rc, out, _ = run(adb_with(), host)
    check("[FAIL] fakenet" in out and "python_win is not configured" in out, f"host ValueError message shown:\n{out}")
    adb = adb_with(sim=("shell", r"getprop gsm\.sim\.state", lambda c: (_ for _ in ()).throw(RuntimeError("hunter2-secret"))))
    rc, out, _ = run(adb)
    check("hunter2-secret" not in out and "[FAIL] sim: error: RuntimeError" in out,
          f"adb-side error text never shown: {out}")


def test_windows_host_stops_the_hotspot():
    from anubee_host.preflight import WindowsHost
    seen = []

    class R:
        stdout, returncode = b"", 0

    def runner(argv, **kw):
        seen.append(argv)
        r = R()
        if argv[0] == "wslpath":
            r.stdout = (argv[-1] + "\n").encode()
        return r
    WindowsHost(cfg(), runner=runner).stop_hotspot()
    ps = [a for a in seen if a[0] == "powershell.exe"]
    check(ps and ps[-1][-1] == "stop" and ps[-1][ps[-1].index("-File") + 1].endswith("hotspot.ps1"),
          f"runs hotspot.ps1 stop: {ps}")


def main():
    test_sim_parser()
    test_wifi_and_tethering_parsers()
    test_all_green()
    test_refuses_sim()
    test_refuses_mobile_data()
    test_refuses_usb_tethering()
    test_refuses_uplink_route()
    test_every_fatal_check_withholds_probes()
    test_refuses_bluetooth()
    test_refuses_tethering()
    test_refuses_locked()
    test_hotspot_modes()
    test_host_errors_fail_closed()
    test_wrong_ssid_is_fatal_and_never_connects()
    test_refuses_when_jail_off_flag_set()
    test_refuses_when_jail_check_fails()
    test_leak_probe()
    test_anubee_missing()
    test_stops_at_first_adb_failure()
    test_windows_host_commands()
    test_no_uplink_is_proven_from_the_phone()
    test_no_uplink_probe_needs_the_jail()
    test_no_uplink_router_attestation()
    test_guard_shows_host_value_errors_only()
    test_windows_host_stops_the_hotspot()
    print(f"test_preflight: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
