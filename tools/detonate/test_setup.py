#!/usr/bin/env python3
# Self-asserting tests for setup, relearn, clean and report (FakeAdb phone sim, temp dirs only).
# Run: python3 tools/detonate/test_setup.py  (no pytest dependency)
import contextlib
import io
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "testdata"))
from anubee_host import cli, config, phonestate, setup as setupmod  # noqa: E402
from anubee_host.config import LabConfig  # noqa: E402
from phonesim import PKG, make_phone  # noqa: E402

checks = 0
failures = 0
CRED = "hunter2-Zq9!lab"
KS = "ks-Secret-77"
MB = "mb-Key-12345"


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


class Clock:
    def __init__(self):
        self.t, self.sleeps = datetime(2026, 11, 29, 10, 0, 0), []

    def now(self):
        self.t += timedelta(seconds=1)
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)


class Host:
    def __init__(self, out=""):
        self.out, self.started = out, 0

    def start_hotspot(self):
        self.started += 1
        return self.out


def captured(fn, *a, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(*a, **kw)
    return rc, out.getvalue(), err.getvalue()


def lab(tmp):
    return LabConfig(profile_dir=str(tmp / "prof"), runs_dir=str(tmp / "runs"), keystore=str(tmp / "ks"),
                     fakenet_log=str(tmp / "fn.jsonl"), ssid="")


def extend(fake, extra):
    for e in extra:
        fake.add(*e)
    return fake


def setup_phone(**over):
    f = make_phone(**over)
    st = f.st
    st["wifi"] = []
    st["jail_ok"] = True
    f.script[0:0] = [
        ("su", r"pm list packages$", lambda c: "package:com.android.chrome\npackage:com.topjohnwu.magisk\n"
                                                "package:me.weishu.kernelsu\n"),
        ("su", r"JAIL_OK", lambda c: "JAIL_OK\n" if st["jail_ok"] else "JAIL_FAIL\n"),
        ("su", r"cmd wifi", lambda c: st["wifi"].append(c) or "Connection initiated\n"),
        ("su", r"rm -f .*(off|hotspot\.cred)", ""),
        ("su", r"cat .*hotspot\.cred", ""),
        ("exec_in", r"cat > ", 0),
    ]
    return f


def tools_dir(tmp):
    d = tmp / "tools"
    d.mkdir()
    (d / "anubee").write_bytes(b"\x7fELF-fake")
    return d / "anubee"


def answers(mapping):
    seen = []

    def ask(prompt):
        seen.append(prompt)
        for k, v in mapping.items():
            if k in prompt:
                return v
        return ""
    ask.seen = seen
    return ask


def run_setup(tmp, f, ask, host=None, getpass=None, which=lambda t: "/usr/bin/" + t, check_rc=0, cfg=None):
    cfg = cfg or lab(tmp)
    host = host or Host()
    sleeps = []
    rc, out, err = captured(setupmod.setup_main, cfg, f, host, ask, getpass=getpass or (lambda p: CRED),
                            which=which, check=lambda a, c, h: check_rc, sleep=sleeps.append,
                            cfg_path=str(tmp / "lab.json"), anubee_bin=tools_dir(tmp) if not (tmp / "tools").exists()
                            else tmp / "tools" / "anubee")
    return rc, out, err, cfg, host


YES = {"SSID": "labnet", "mode": "windows", "no sample has been installed": "yes", "Continue": "y",
       "relearn": "n", "keystore": "n", "MalwareBazaar": "n"}


def test_setup_reports_missing_tools_in_one_line():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone()
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES), which=lambda t: None if t in ("aapt", "7z") else "/x")
        lines = [l for l in (out + err).splitlines() if "missing" in l]
        check(rc == 1 and len(lines) == 1 and "aapt" in lines[0] and "7z" in lines[0] and "adb" not in lines[0].split("install")[0],
              f"one missing-tools line: {rc} {lines}")
        check(f.calls == [], "nothing touched the phone")


def test_setup_installs_jail_and_boot_hook():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        f = setup_phone()
        rc, out, err, cfg, host = run_setup(tmp, f, answers(YES))
        ins = f.calls_of("exec_in")
        check(rc == 0, f"setup ok: {rc} {out} {err}")
        for dest in ("/data/adb/anubee-lab/lab-net.sh", "/data/adb/anubee-lab/lab-net-boot.sh",
                     "/data/adb/anubee-lab/lab.conf", "/data/adb/service.d/", cfg.anubee_path):
            check(any(dest in c for c in ins), f"exec_in to {dest}")
        check(any(b"LAB=192.168.137.1" in x and b"IF=wlan0" in x for x in f.exec_in_data), "lab.conf content pushed")
        su = f.calls_of("su")
        i_on = next((i for i, c in enumerate(su) if "lab-net.sh on" in c), None)
        i_wifi = next((i for i, c in enumerate(su) if "cmd wifi connect-network" in c), None)
        check(i_on is not None and i_wifi is not None and i_on < i_wifi, "jail on before the join")
        check(any("rm -f" in c and "/off" in c for c in su[:i_on]), "off flag cleared before on")
        check(cfg.ssid == "labnet" and config.load(tmp / "lab.json").ssid == "labnet", "ssid saved to lab config")
        check(host.started == 1, "hotspot started once")
        check(phonestate.load_baseline(cfg.profile_dir) is not None, "baseline stored")
        check("magisk" in out and "kernelsu" in out, "giveaways listed")
        check(out.count("giveaway") == 1, "giveaways shown once")


def test_setup_baseline_gate():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        f = setup_phone()
        a = dict(YES)
        a["no sample has been installed"] = "no"
        rc, out, err, cfg, _ = run_setup(tmp, f, answers(a))
        check(rc == 1 and not any("cmd wifi" in c for c in f.calls_of("su")), f"no confirmation, no join: {rc}")
        check(phonestate.load_baseline(cfg.profile_dir) is None, "no baseline without the confirmation")
        # a baseline exists and the phone has a non-baseline package: refuse to join, never ask to re-confirm
        f = setup_phone()
        cfg = lab(tmp)
        phonestate.save_baseline(cfg.profile_dir, phonestate.snapshot(f))
        f.st["packages"].add(f"package:{PKG}")
        ask = answers(YES)
        rc, out, err, _, _ = run_setup(tmp, f, ask, cfg=cfg)
        check(rc == 1 and not any("cmd wifi" in c for c in f.calls_of("su")), f"dirty phone, no join: {rc}")
        check("clean" in (out + err) and not any("no sample has been installed" in p for p in ask.seen),
              "tells the user to run clean")


def test_setup_never_echoes_key():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        f = setup_phone()
        a = dict(YES)
        a.update({"keystore": "y", "MalwareBazaar": "y"})
        secrets = {"keystore": KS, "MalwareBazaar": MB, "hotspot": CRED}
        gp = lambda p: next(v for k, v in secrets.items() if k.lower() in p.lower())  # noqa: E731
        rc, out, err, cfg, _ = run_setup(tmp, f, answers(a), getpass=gp)
        check(rc == 0, f"ok {rc} {err}")
        for s in (CRED, KS, MB):
            check(s not in out and s not in err, "secret absent from stdout/stderr")
            printed = " ".join(f"{m} {c}" for m, c in f.calls)
            check(s not in printed, "secret absent from every FakeAdb call's printed form")
            check(not any(s in p.read_text() for p in (tmp / "lab.json",) if p.exists()), "secret not in lab.json")
        check(any(CRED.encode() in x for x in f.exec_in_data), "credential travelled only as exec_in data")
        check(config.read_secret("hotspot", cfg.profile_dir) == CRED, "hotspot secret stored")
        check(config.read_secret("keystore", cfg.profile_dir) == KS, "keystore secret stored")
        check(config.read_secret("malwarebazaar", cfg.profile_dir) == MB, "mb key stored")
        cred_calls = [c for c in f.calls_of("exec_in") if "hotspot.cred" in c]
        check(len(cred_calls) == 1 and "umask 077" in cred_calls[0], "credential file written 0600 via exec_in")
        su = f.calls_of("su")
        i_cat = next(i for i, c in enumerate(su) if "cmd wifi connect-network" in c)
        check('$(cat ' in su[i_cat] and any("rm -f" in c and "hotspot.cred" in c for c in su[i_cat:]),
              "snippet reads the file; the file is deleted afterwards")


def test_setup_removes_cred_file_when_join_fails():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone()
        f.script.insert(0, ("su", r"cmd wifi", lambda c: (_ for _ in ()).throw(RuntimeError("adb gone"))))
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES))
        check(rc != 0 and any("rm -f" in c and "hotspot.cred" in c for c in f.calls_of("su")),
              f"cred file removed in finally: {rc}")


def test_setup_jail_failure_stops_before_join():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone()
        f.st["jail_ok"] = False
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES))
        check(rc == 1 and not any("cmd wifi" in c for c in f.calls_of("su")), f"no join without a jail: {rc}")


def trace_phone():
    f = make_phone()
    st = f.st
    f.script[0:0] = [
        ("su", r"rm -rf", lambda c: st.update(ran=False) or ""),
        ("su", r"setsid", lambda c: st.update(alive=True, ran=True) or ""),
        ("su", r"test -e .*run\.jsonl", lambda c: "y\n" if st.get("ran") else "n\n"),
        ("shell", r"resolve-activity.*'com\.sys\.noactivity'", "No activity found\n"),
        ("shell", r"pm list packages -s", lambda c: "package:com.android.settings\npackage:com.vendor.dialer\n"
         "package:com.sys.one\npackage:com.sys.two\npackage:com.sys.noactivity\npackage:com.sys.three\n"
         "package:com.sys.four\npackage:com.sys.five\npackage:com.sys.launcher3\n"),
        ("shell", r"resolve-activity.*'com\.sys\.nolauncher'", "No activity found\n"),
    ]
    return f


def test_relearn_writes_device_layer():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        f = trace_phone()
        f.st["files"]["run.jsonl"] = (b'{"type":"binder","pkg":"x"}\n')
        phonestate.save_baseline(cfg.profile_dir, phonestate.snapshot(f))
        clock = Clock()
        rc, out, err = captured(setupmod.relearn_main, cfg, f, Host(), None, clock=clock,
                                check=lambda a, c, h: 0)
        check(rc == 0, f"relearn ok: {rc} {out} {err}")
        layer = Path(cfg.profile_dir) / "noise-device.json"
        check(layer.exists(), "noise-device.json written")
        prof = json.loads(layer.read_text())
        check(len(prof["apps"]) == 4, f"first four launcher apps traced: {prof['apps']}")
        check("com.android.settings" not in prof["apps"] and "com.vendor.dialer" not in prof["apps"]
              and "com.sys.noactivity" not in prof["apps"] and "com.sys.launcher3" not in prof["apps"], "excluded apps skipped")
        runs = sorted(os.listdir(cfg.runs_dir))
        check(len(runs) == 4 and all("-baseline-" in r for r in runs), f"run dirs named baseline: {runs}")
        check(clock.sleeps.count(90) == 4, f"each traced for 90 s: {clock.sleeps}")
        check(not any("pm grant" in c or "appops set" in c for _, c in f.calls), "no grants")
        check(not any("pm install" in c or "pm uninstall" in c for _, c in f.calls), "nothing installed or removed")
        check(not (Path(cfg.profile_dir) / "x").exists(), "no stray files")
        # explicit app list, invalid name refused
        rc, out, err = captured(setupmod.relearn_main, cfg, f, Host(), ["bad name;rm"], clock=Clock(),
                                check=lambda a, c, h: 0)
        check(rc == 2, f"invalid package refused: {rc}")


def test_relearn_refuses_when_preflight_fails():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        f = trace_phone()
        rc, _, _ = captured(setupmod.relearn_main, cfg, f, Host(), None, clock=Clock(), check=lambda a, c, h: 1)
        check(rc == 3 and not (Path(cfg.profile_dir) / "noise-device.json").exists(), f"preflight gate: {rc}")


def dirty_phone(**over):
    kw = dict(packages={"package:com.android.chrome", f"package:{PKG}", "package:com.dropped.helper"},
              admins=[f"ComponentInfo{{{PKG}/{PKG}.Adm}}"], a11y=f"{PKG}/{PKG}.Svc", notif=f"{PKG}/{PKG}.Nls",
              leftover=True, alive=False)
    kw.update(over)
    f = make_phone(**kw)
    f.st["jail_ok"] = True
    f.script[0:0] = [
        ("su", r"JAIL_OK", "JAIL_OK\n"),
        ("su", r"rm -rf", lambda c: (f.st.update(files={}, leftover=False) or "")),
        ("su", r"rm -f", ""),
    ]
    return f


def clean_baseline(tmp, cfg):
    base = make_phone()
    phonestate.save_baseline(cfg.profile_dir, phonestate.snapshot(base))


def run_clean(cfg, f, ask=None, discard=False, clock=None):
    return captured(setupmod.clean_main, cfg, f, ask or answers({}), discard=discard, clock=clock or Clock())


def test_clean_restores_baseline():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        clean_baseline(tmp, cfg)
        f = dirty_phone()
        rc, out, err = run_clean(cfg, f)
        check(rc == 0, f"clean exits 0: {rc} {out} {err}")
        ok, issues = phonestate.is_clean(f, phonestate.load_baseline(cfg.profile_dir))
        check(ok, f"phone matches baseline: {issues}")
        calls = [c for _, c in f.calls]
        i_pull = next(i for i, c in enumerate(calls) if "run.jsonl ->" in c)
        i_rm = next(i for i, c in enumerate(calls) if "rm -rf" in c)
        i_un = next(i for i, c in enumerate(calls) if "pm uninstall" in c)
        i_on = next(i for i, c in enumerate(calls) if "lab-net.sh" in c and " on" in c)
        check(i_on < i_pull < i_un and i_pull < i_rm, f"jail on, then collect, then uninstall and delete: {i_on} {i_pull} {i_un} {i_rm}")
        rd = os.listdir(cfg.runs_dir)
        check(len(rd) == 1 and (Path(cfg.runs_dir) / rd[0] / "run.jsonl").exists(), f"run kept in a run dir: {rd}")
        check(f.st["a11y"] == "null" and f.st["admins"] == [] and f.st["packages"] == {"package:com.android.chrome"},
              "state reverted")


def test_clean_needs_baseline_and_a_phone():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        f = dirty_phone()
        rc, out, err = run_clean(cfg, f)
        check(rc == 1 and f.calls == [], f"no baseline: refuse before touching the phone: {rc}")
        clean_baseline(Path(d), cfg)
        f = dirty_phone(state="offline")
        rc, out, err = run_clean(cfg, f)
        check(rc == 1 and not any("pm uninstall" in c for _, c in f.calls), f"unreachable phone: {rc}")


def test_clean_collect_failure_keeps_everything():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = dirty_phone(tar_rc=1)
        rc, out, err = run_clean(cfg, f)
        calls = [c for _, c in f.calls]
        check(rc == 6, f"collect failed -> 6: {rc} {out} {err}")
        check(not any("rm -rf" in c for c in calls) and not any("pm uninstall" in c for c in calls),
              "nothing deleted or uninstalled")
        check(any("pm disable-user" in c for c in calls), "sample quarantined (disabled)")


def test_clean_discard_is_explicit():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = dirty_phone(tar_rc=1)
        rc, out, err = run_clean(cfg, f, discard=True)
        calls = [c for _, c in f.calls]
        check(rc == 0 and any("rm -rf" in c for c in calls) and not any("run.jsonl ->" in c for c in calls),
              f"--discard skips collect and deletes: {rc}")


def test_clean_kills_a_running_tracer():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = dirty_phone()
        f.st.update(alive=True, started=True)
        rc, _, _ = run_clean(cfg, f)
        check(any("kill -INT" in c for c in f.calls_of("su")) and rc == 0, f"tracer interrupted: {rc}")


ADMIN = f"{PKG}/{PKG}.Adm"
POLICY = ('<?xml version=\'1.0\' encoding=\'utf-8\' standalone=\'yes\' ?>\n<policies>\n'
          '<admin name="other.pkg/other.pkg.Adm">\n<policies flags="1" />\n</admin>\n'
          f'<admin name="{ADMIN}">\n<policies flags="3" />\n</admin>\n</policies>\n')


def admin_phone(policy=POLICY, admin=ADMIN, reboot_removes=True):
    """A phone where dpm cannot remove a non-test admin; the xml edit plus a reboot does."""
    f = dirty_phone(admins=[f"ComponentInfo{{{admin}}}"] if admin else [])
    st = f.st
    st.update(policy=policy, rebooted=False, edited=False, bak=None)

    def uninstall(cmd):
        blocked = st["admins"] and not st["rebooted"] and PKG in cmd
        if blocked:
            return "Failure [DELETE_FAILED_DEVICE_POLICY_MANAGER]\n"
        m = re.search(r"pm uninstall '([^']*)'", cmd)
        st["packages"].discard("package:" + m.group(1))
        return "Success\n"

    def reboot(cmd):
        st["rebooted"] = True
        if st["edited"] and reboot_removes:
            st["admins"] = []
        return ""

    def write_back(cmd):
        st["edited"] = True
        return "OK\n"
    f.script[0:0] = [
        ("su", r"dpm remove-active-admin", "java.lang.SecurityException: Admin is not a test-only admin\n"),
        ("shell", r"pm uninstall", uninstall),
        ("su", r"^reboot", reboot),
        ("su", r"cat /data/system/device_policies\.xml$", lambda c: st["policy"]),
        ("su", r"cp -p .*device_policies\.xml.*bak", lambda c: st.update(bak=st["policy"]) or "OK\n"),
        ("su", r"cat .*policies\.xml\.new.* > .*device_policies\.xml", write_back),
        ("su", r"cat .*anubee-bak", lambda c: st["bak"] or ""),
        ("exec_in", r"policies\.xml\.new", lambda c: 0),
        ("shell", r"getprop sys\.boot_completed", "1\n"),
    ]
    return f


def test_clean_root_route_removes_admin_after_reboot():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone()
        asked = answers({"reboot": "y"})
        rc, out, err = run_clean(cfg, f, ask=asked)
        su = f.calls_of("su")
        check(rc == 0, f"clean after reboot: {rc} {out} {err}")
        check(any("pm disable-user" in c and PKG in c for c in su), "package disabled")
        check(any("cp -p" in c and "device_policies.xml" in c for c in su), "backup taken first")
        new = next((x for x in f.exec_in_data if b"<policies>" in x), b"").decode()
        check(ADMIN not in new and "other.pkg/other.pkg.Adm" in new and new.count("<admin ") == 1,
              f"only the matching admin removed: {new!r}")
        check(any("reboot" in p for p in asked.seen), "user was asked about the reboot")
        check([c for c in su if c.startswith("reboot")] != [], "reboot issued after asking")
        check("reboot" in out.lower(), "user told a reboot is required")
        check(f.st["packages"] == {"package:com.android.chrome"}, "uninstalled after the reboot")


def test_clean_root_route_never_reboots_without_ask():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone()
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "n"}))
        check(rc == 5, f"declined reboot -> not clean (5): {rc}")
        check(not any(c.startswith("reboot") for c in f.calls_of("su")), "no reboot")
        check("reboot" in (out + err).lower() and "required" in (out + err).lower(), "user told what to do")


def test_clean_root_route_refuses_bad_component_and_odd_xml():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        bad = "com.x/com.x.A;reboot"
        f = admin_phone(admin=bad)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and not f.exec_in_data and not any("device_policies" in c for c in f.calls_of("su")),
              f"bad component name: no xml touched: {rc}")
        check(not any(c.startswith("reboot") for c in f.calls_of("su")), "no reboot offered")
        f = admin_phone(policy="not xml at all <<<")
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and not f.exec_in_data, f"unparseable policy file is left alone: {rc}")
        f = admin_phone(policy=POLICY.replace(f'<admin name="{ADMIN}">', f'<admin name="{ADMIN}x">'))
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and not f.exec_in_data, f"admin not in the file: nothing written: {rc}")


def test_report_rebuilds_with_merged_profile():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        rd = tmp / "runs" / "r1"
        rd.mkdir(parents=True)
        (rd / "run.jsonl").write_text('{"type":"binder","pkg":"x"}\n')
        (rd / "run.jsonl.marks").write_text("")
        (rd / "meta.txt").write_text(f"family=f\npackage={PKG}\nsha256={'a' * 64}\n")
        (rd / "badging.txt").write_text("uses-permission: name='android.permission.CAMERA'\n")
        Path(cfg.profile_dir).mkdir(parents=True)
        (Path(cfg.profile_dir) / "noise-device.json").write_text(json.dumps(
            {"version": 1, "name": "dev", "apps": ["a", "b"], "min_apps": 2, "keys": {}}))
        rc, out, err = captured(setupmod.report_main, rd, cfg)
        html = (rd / "report.html").read_text() if (rd / "report.html").exists() else ""
        check(rc == 0 and "base Android 16 + device layer" in html, f"report rebuilt with merged profile: {rc} {err}")
        rc, _, err = captured(setupmod.report_main, tmp / "nope", cfg)
        check(rc == 2, f"missing run dir: {rc}")


def test_cli_wires_the_four():
    saved = (setupmod.setup_main, setupmod.relearn_main, setupmod.clean_main, setupmod.report_main)
    seen = {}
    try:
        setupmod.setup_main = lambda cfg, adb, host, **kw: seen.update(setup=1) or 0
        setupmod.relearn_main = lambda cfg, adb, host, apps: seen.update(relearn=apps) or 0
        setupmod.clean_main = lambda cfg, adb, discard=False, **kw: seen.update(clean=discard) or 0
        setupmod.report_main = lambda run_dir, cfg=None: seen.update(report=str(run_dir)) or 0
        for argv in (["setup"], ["relearn", "com.a.b"], ["clean", "--discard"], ["report", "/x/y"]):
            captured(cli.main, argv, adb=object())
        check(seen == {"setup": 1, "relearn": ["com.a.b"], "clean": True, "report": "/x/y"}, f"cli wiring: {seen}")
    finally:
        setupmod.setup_main, setupmod.relearn_main, setupmod.clean_main, setupmod.report_main = saved


def test_detonate_passes_stored_keystore_secret():
    saved = (cli.runmod.detonate, cli.config.read_secret, cli.config.load)
    seen = {}
    try:
        cli.runmod.detonate = lambda sample, cfg, adb, host, **kw: seen.update(kw) or "/r"
        cli.config.load = lambda *a: LabConfig()
        cli.config.read_secret = lambda name, dir=None: KS if name == "keystore" else None
        captured(cli.main, ["detonate", "a" * 64], adb=object())
        check(seen.get("ks_pass") == KS, f"stored keystore secret reaches detonate: {sorted(seen)}")
        cli.config.read_secret = lambda name, dir=None: None
        seen.clear()
        captured(cli.main, ["detonate", "a" * 64], adb=object())
        check("ks_pass" not in seen, "no secret: run.py default applies")
    finally:
        cli.runmod.detonate, cli.config.read_secret, cli.config.load = saved


def main():
    test_detonate_passes_stored_keystore_secret()
    test_setup_reports_missing_tools_in_one_line()
    test_setup_installs_jail_and_boot_hook()
    test_setup_baseline_gate()
    test_setup_never_echoes_key()
    test_setup_removes_cred_file_when_join_fails()
    test_setup_jail_failure_stops_before_join()
    test_relearn_writes_device_layer()
    test_relearn_refuses_when_preflight_fails()
    test_clean_restores_baseline()
    test_clean_needs_baseline_and_a_phone()
    test_clean_collect_failure_keeps_everything()
    test_clean_discard_is_explicit()
    test_clean_kills_a_running_tracer()
    test_clean_root_route_removes_admin_after_reboot()
    test_clean_root_route_never_reboots_without_ask()
    test_clean_root_route_refuses_bad_component_and_odd_xml()
    test_report_rebuilds_with_merged_profile()
    test_cli_wires_the_four()
    print(f"test_setup: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
