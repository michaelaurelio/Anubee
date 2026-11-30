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
from anubee_host import cli, config, phonestate, run as runmod, setup as setupmod  # noqa: E402
from anubee_host.config import LabConfig  # noqa: E402
from phonesim import PKG, make_phone, make_tar  # noqa: E402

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


class Runner:
    """Stands in for subprocess.run: keytool (creates the file it is told to), where.exe and wslpath."""
    def __init__(self, keytool_rc=0, where=b"C:\\Python\\python.exe\r\n", where_rc=0):
        self.calls, self.envs, self.keytool_rc, self.where, self.where_rc = [], [], keytool_rc, where, where_rc

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        self.envs.append(kw.get("env"))

        class R:
            returncode, stdout = 0, b""
        r = R()
        if argv[0] == "keytool":
            r.returncode = self.keytool_rc
            if self.keytool_rc == 0:
                Path(argv[argv.index("-keystore") + 1]).write_bytes(b"jks")
        elif argv[0] == "where.exe":
            r.returncode, r.stdout = self.where_rc, self.where
        elif argv[0] == "wslpath":
            r.stdout = b"/mnt/c/Python/python.exe\n"
        return r


def captured(fn, *a, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(*a, **kw)
    return rc, out.getvalue(), err.getvalue()


def lab(tmp):
    return LabConfig(profile_dir=str(tmp / "prof"), runs_dir=str(tmp / "runs"), keystore=str(tmp / "ks"),
                     fakenet_log=str(tmp / "fn.jsonl"), ssid="", python_win="/mnt/c/Python/python.exe")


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
        ("su", r"mkdir -p /data/adb/anubee-lab", lambda c: "OK\n" if st.get("mkdir_ok", True) else ""),
        ("su", r"pgrep -f", lambda c: st.get("pgrep", "none\n")),
        ("su", r"test -e .*hotspot\.cred", lambda c: "y\n" if st.get("cred") else "n\n"),
        ("su", r"rm -f .*(off|hotspot\.cred)", ""),
        ("su", r"cat .*hotspot\.cred", ""),
        ("su", r"^chmod \d+ .* && mv -f ", "OK\n"),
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


def run_setup(tmp, f, ask, host=None, getpass=None, which=lambda t: "/usr/bin/" + t, check_rc=0, cfg=None,
              runner=None, make_host=None):
    cfg = cfg or lab(tmp)
    host = host or Host()
    sleeps = []
    runner = runner or Runner()
    rc, out, err = captured(setupmod.setup_main, cfg, f, host, ask, getpass=getpass or (lambda p: CRED),
                            which=which, check=lambda a, c, h: check_rc, sleep=sleeps.append,
                            runner=runner, make_host=make_host, cfg_path=str(tmp / "lab.json"), anubee_bin=tools_dir(tmp) if not (tmp / "tools").exists()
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
        allc = f.calls
        i_mk = next((i for i, (m, c) in enumerate(allc) if m == "su" and "mkdir -p /data/adb/anubee-lab" in c), None)
        i_first = next((i for i, (m, c) in enumerate(allc) if m == "exec_in" and "/data/adb/anubee-lab" in c), None)
        check(i_mk is not None and i_first is not None and i_mk < i_first and "chmod 700" in allc[i_mk][1],
              f"LAB_DIR created 0700 before the first push: {i_mk} {i_first}")
        i_hook = max(i for i, (m, c) in enumerate(allc) if m == "exec_in" and "/data/adb/service.d/" in c)
        check(any(m == "su" and "setsid" in c and "lab-net-boot.sh" in c for m, c in allc[i_hook:]),
              "watchdog started after the hook is installed")
        check("service.d" in out, "hint about the root manager running service.d")
        starts = [c for m, c in allc if m == "su" and "setsid" in c and "lab-net-boot.sh" in c]
        check(len(starts) == 1 and "LAB_NET_NO_RESET=1" in starts[0], f"watchdog started once without the lock reset: {starts}")
        check(any("pgrep -f" in c and "ab-net-boot.sh" in c for m, c in allc), "checked for a running watchdog first")
        check(cfg.ssid == "labnet" and config.load(tmp / "lab.json").ssid == "labnet", "ssid saved to lab config")
        check(host.started == 1, "hotspot started once")
        check(phonestate.load_baseline(cfg.profile_dir) is not None, "baseline stored")
        check("magisk" in out and "kernelsu" in out, "giveaways listed")
        check(out.count("giveaway") == 1, "giveaways shown once")


def test_setup_builds_the_host_for_the_chosen_mode():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        old, new, made = Host(), Host(), []
        a = dict(YES)
        a["mode"] = "windows"
        c = LabConfig(**{**lab(tmp).__dict__, "hotspot_mode": "router", "router_attested": True})
        rc, out, err, cfg, _ = run_setup(tmp, setup_phone(), answers(a), host=old, cfg=c,
                                         make_host=lambda c2: made.append(c2.hotspot_mode) or new)
        check(rc == 0 and made == ["windows"] and new.started == 1 and old.started == 0,
              f"router -> windows: a windows host is built and used: {rc} {err!r} {made} {new.started} {old.started}")


def test_setup_keeps_an_existing_keystores_password():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        Path(cfg.keystore).write_bytes(b"old jks")
        a = dict(YES)
        a["keystore"] = "y"
        rc, out, err, cfg, _ = run_setup(tmp, setup_phone(), answers(a), cfg=cfg,
                                         getpass=lambda p: KS if "keystore" in p else CRED)
        check(config.read_secret("keystore", cfg.profile_dir) is None and "already exists" in err and KS not in out + err,
              f"a new password is not stored over an existing keystore: {config.read_secret('keystore', cfg.profile_dir)!r} {err!r}")


def test_setup_router_needs_a_typed_attestation():
    a = {"attest": "yes"}
    a.update(YES)
    a["mode"] = "router"
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        f = setup_phone()
        n = {"attest": "no"}
        n.update(a)
        n["attest"] = "no"
        rc, out, err, cfg, _ = run_setup(tmp, f, answers(n))
        check(rc == 1 and "not attested" in err and f.calls == [] and not cfg.router_attested,
              f"no attestation, no setup: {rc} {err!r}")
        check(not (tmp / "lab.json").exists(), "refusal saves nothing")
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        f = setup_phone()
        ask = answers(a)
        rc, out, err, cfg, _ = run_setup(tmp, f, ask)
        saved = config.load(tmp / "lab.json")
        check(rc == 0 and saved.router_attested is True and re.match(r"\d{4}-\d\d-\d\dT", saved.router_attested_at),
              f"attested and stored with a timestamp: {rc} {saved.router_attested} {saved.router_attested_at}")
        again = LabConfig(**{**saved.__dict__})
        ask2 = answers(a)
        run_setup(tmp, setup_phone(), ask2, cfg=again)
        check(not any("attest" in p for p in ask2.seen), "asked only once")


def test_setup_creates_the_lab_keystore_once():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        r = Runner()
        rc, out, err, cfg, _ = run_setup(tmp, setup_phone(), answers(YES), runner=r)
        ks = [c for c in r.calls if c[0] == "keytool"]
        check(rc == 0 and len(ks) == 1, f"keytool ran once: {rc} {err!r} {ks}")
        argv = ks[0]
        for want in ("-genkeypair", "lab", "RSA", "2048", "10000", "CN=anubee-lab", "-storepass:env", "-keypass:env",
                     "ANUBEE_KS_PASS"):
            check(want in argv, f"keytool argv has {want}")
        check(argv[argv.index("-keystore") + 1] == cfg.keystore, "writes the configured keystore")
        env = next(e for c, e in zip(r.calls, r.envs) if c[0] == "keytool")
        check(env["ANUBEE_KS_PASS"] == setupmod.LAB_KS_PASS and setupmod.LAB_KS_PASS not in " ".join(argv),
              "default password travels in the environment, not argv")
        check(oct(os.stat(cfg.keystore).st_mode & 0o777) == "0o600", "keystore is 0600")
        r2 = Runner()
        run_setup(tmp, setup_phone(), answers(YES), cfg=cfg, runner=r2)
        check(not [c for c in r2.calls if c[0] == "keytool"], "an existing keystore is left alone")
    with tempfile.TemporaryDirectory() as d:        # the stored keystore secret is the password
        tmp = Path(d)
        r = Runner()
        a = dict(YES)
        a["keystore"] = "y"
        gp = lambda p: KS if "keystore" in p else CRED  # noqa: E731
        rc, out, err, cfg, _ = run_setup(tmp, setup_phone(), answers(a), getpass=gp, runner=r)
        env = next(e for c, e in zip(r.calls, r.envs) if c[0] == "keytool")
        argv = next(c for c in r.calls if c[0] == "keytool")
        check(env["ANUBEE_KS_PASS"] == KS and KS not in " ".join(argv) and KS not in out + err,
              "stored keystore secret is used, via env only")
    with tempfile.TemporaryDirectory() as d:
        rc, out, err, cfg, _ = run_setup(Path(d), setup_phone(), answers(YES), runner=Runner(keytool_rc=1))
        check(rc == 1 and "keystore" in err and not os.path.exists(cfg.keystore), f"keytool failure is reported: {rc} {err!r}")
        rc, out, err, _, _ = run_setup(Path(d), setup_phone(), answers(YES),
                                       which=lambda t: None if t == "keytool" else "/x")
        check(rc == 1 and "keytool" in err and "missing" in err, "keytool is a host tool")


def test_setup_fills_an_empty_python_win():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        cfg.python_win = ""
        r = Runner()
        rc, out, err, cfg, _ = run_setup(tmp, setup_phone(), answers(YES), cfg=cfg, runner=r)
        check(rc == 0 and cfg.python_win == "/mnt/c/Python/python.exe" and
              config.load(tmp / "lab.json").python_win == "/mnt/c/Python/python.exe",
              f"detected python saved: {rc} {cfg.python_win!r} {err!r}")
        check(["where.exe", "python"] in r.calls, "asked where.exe")
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        cfg.python_win = ""
        a = {"Windows python": "/mnt/c/Other/python.exe"}
        a.update(YES)
        rc, _, _, cfg, _ = run_setup(tmp, setup_phone(), answers(a), cfg=cfg)
        check(cfg.python_win == "/mnt/c/Other/python.exe", "a typed path wins over the detected one")
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        cfg.python_win = ""
        rc, out, err, cfg, _ = run_setup(tmp, setup_phone(), answers(YES), cfg=cfg, runner=Runner(where=b"", where_rc=1))
        check(rc == 1 and "python_win" in err and cfg.python_win == "", f"none found and none typed: refused: {rc} {err!r}")
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cfg = lab(tmp)
        r = Runner()
        run_setup(tmp, setup_phone(), answers(YES), cfg=cfg, runner=r)
        check(["where.exe", "python"] not in r.calls, "a configured python_win is not re-asked")


def test_setup_warns_on_an_unclear_watchdog_probe():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone(pgrep="???\n")
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES))
        check("watchdog" in err and "pgrep" in err, f"unclear pgrep warns: {err!r}")
        check(not any("lab-net-boot.sh" in c and "setsid" in c for c in f.calls_of("su")), "and does not start a second one")
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone(pgrep="4242\n")
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES))
        check("watchdog" not in err, f"a pid is a clear answer, no warning: {err!r}")


def test_setup_stops_when_the_package_list_is_unreadable():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone()
        f.script.insert(0, ("shell", r"pm list packages", ""))
        rc, out, err, cfg, _ = run_setup(Path(d), f, answers(YES))
        check(rc == 1 and phonestate.load_baseline(cfg.profile_dir) is None and "baseline" in err,
              f"no baseline from an empty package list: {rc} {err!r}")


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


def test_setup_does_not_start_a_second_watchdog():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone()
        f.st["pgrep"] = "4242\n"
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES))
        check(rc == 0 and not any("setsid" in c and "lab-net-boot.sh" in c for c in f.calls_of("su")),
              f"a running watchdog is left alone: {rc}")


def test_setup_stops_when_lab_dir_cannot_be_created():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone()
        f.st["mkdir_ok"] = False
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES))
        check(rc == 1 and not f.calls_of("exec_in"), f"no push without the dir: {rc}")


def test_setup_removes_stale_credential_file():
    with tempfile.TemporaryDirectory() as d:
        f = setup_phone()
        f.st["cred"] = True
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES))
        check("credential" in err and rc == 0, f"stale cred warned about: {rc} {err}")


def test_setup_rejects_ipv6_lab_ip():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        cfg.lab_ip = "fe80::1"
        f = setup_phone()
        rc, out, err, _, _ = run_setup(Path(d), f, answers(YES), cfg=cfg)
        check(rc == 1 and f.calls == [], f"ipv6 refused: {rc}")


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


def test_relearn_refuses_an_unclean_phone():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        f = trace_phone()
        phonestate.save_baseline(cfg.profile_dir, phonestate.snapshot(f))
        f.st["packages"].add(f"package:{PKG}")
        rc, _, err = captured(setupmod.relearn_main, cfg, f, Host(), None, clock=Clock(), check=lambda a, c, h: 0)
        check(rc == 4 and "clean" in err and not any("setsid" in c for _, c in f.calls), f"unclean phone refused: {rc}")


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
        ("su", r"test -e .*hotspot\.cred", lambda c: "y\n" if f.st.get("cred") else "n\n"),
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
        i_pull = next(i for i, c in enumerate(calls) if "cat '" in c and "run.jsonl'" in c)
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
        check(rc == 0 and any("rm -rf" in c for c in calls) and not any("cat '" in c and "run.jsonl'" in c for c in calls),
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


PX = "/data/system/device_policies.xml"


def admin_phone(policy=POLICY, admin=ADMIN, abx=False, tools=True, dpm_ok_on=None, stage_rc=0, cat_new_ok=True,
                corrupt_mv=0, quarantine_ok=True, restorecon_ok=True, bad_readback=False):
    """A phone where dpm cannot remove a non-test admin (unless dpm_ok_on says which dpm call works); the
    policy-file edit plus a reboot does. A tiny fs sim answers the file commands for device_policies.xml."""
    f = dirty_phone(admins=[f"ComponentInfo{{{admin}}}"] if admin else [])
    st = f.st
    fs = {PX: (b"ABX" + policy.encode()) if abx else policy.encode()}
    st.update(rebooted=False, fs=fs, dpm_calls=0, moves=0, edited=False)

    def paths(cmd):
        return re.findall(r"/data/system/device_policies\.xml[\w.\-]*", cmd)

    def uninstall(cmd):
        if st["admins"] and not st["rebooted"] and PKG in cmd:
            return "Failure [DELETE_FAILED_DEVICE_POLICY_MANAGER]\n"
        m = re.search(r"pm uninstall '([^']*)'", cmd)
        st["packages"].discard("package:" + m.group(1))
        return "Success\n"

    def dpm(cmd):
        st["dpm_calls"] += 1
        if dpm_ok_on is not None and st["dpm_calls"] >= dpm_ok_on:
            st["admins"] = []
            return "Success\nOK\n"
        return "java.lang.SecurityException: Admin is not a test-only admin\n"

    def reboot(cmd):
        st["rebooted"] = True
        if st["edited"] or not st["admins"]:
            st["admins"] = []
        else:
            pass
        return ""

    def head(cmd):
        return fs[PX][:3].decode("latin-1")

    def cat(cmd):
        if ">" in cmd:
            return None
        return fs[paths(cmd)[0]].decode()

    def cp(cmd):
        ps = paths(cmd)
        if "&& cat" in cmd:                     # cp -p P new && cat edit > new
            fs[ps[1]] = fs[ps[0]]
            if not cat_new_ok:
                fs[ps[1]] = fs[ps[0]][:10]      # a write cut short
                return ""
            fs[ps[1]] = fs[ps[2]] if ps[2] in fs else b""
            return "OK\n"
        fs[ps[1]] = fs[ps[0]]
        return "OK\n"

    def mv(cmd):
        a, b = paths(cmd)[:2]
        st["moves"] += 1
        if st["moves"] <= int(corrupt_mv):
            fs[b] = b"corrupt"
            fs.pop(a)
        else:
            fs[b] = fs.pop(a)
            st["edited"] = True
        return "OK\n"

    def restore(cmd):
        a, b = paths(cmd)[:2]
        fs[b] = fs[a]
        return ""

    def rm(cmd):
        for x in paths(cmd):
            fs.pop(x, None)
        return ""

    def sha(cmd):
        import hashlib
        return hashlib.sha256(fs[paths(cmd)[0]]).hexdigest() + "\n"

    def abx2xml(cmd):
        a, b = paths(cmd)[:2]
        fs[b] = fs[a][3:]
        return "OK\n"

    def xml2abx(cmd):
        a, b = paths(cmd)[:2]
        fs[b] = b"ABX" + (fs[a].replace(b"flags", b"flagz") if bad_readback else fs[a])
        return "OK\n"

    def stage(cmd, data=None):
        return stage_rc

    def exec_in(cmd):
        return stage_rc
    f.script[0:0] = [
        ("su", r"dpm remove-active-admin", dpm),
        ("shell", r"pm uninstall", uninstall),
        ("su", r"^reboot", reboot),
        ("su", r"pm disable-user", lambda c: "Package new state: disabled-user\n" if quarantine_ok else "Error\n"),
        ("su", r"^head -c 3", head),
        ("su", r"command -v abx2xml", lambda c: "/bin/abx2xml\n/bin/xml2abx\nOK\n" if tools else ""),
        ("su", r"^abx2xml ", abx2xml),
        ("su", r"^xml2abx ", xml2abx),
        ("su", r"^cat '?/data/system/device_policies\.xml[\w.\-]*'?$", cat),
        ("su", r"^cat .*anubee-bak.* > ", restore),
        ("su", r"^cp -p ", cp),
        ("su", r"^chown ", "OK\n"),
        ("su", r"^sha256sum ", sha),
        ("su", r"^mv ", mv),
        ("su", r"^restorecon ", lambda c: "OK\n" if restorecon_ok else ""),
        ("su", r"^rm -f .*device_policies", rm),
        ("exec_in", r"device_policies\.xml\.edit", lambda c: (fs.__setitem__(PX + ".edit", f._last_in()) or stage_rc)),
        ("shell", r"getprop sys\.boot_completed", "1\n"),
    ]
    # exec_in data capture: FakeAdb appends to exec_in_data before replying
    f._last_in = lambda: f.exec_in_data[-1]
    return f


def policy_xml(f):
    return f.st["fs"].get(PX, b"")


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
        check(any(c.startswith("cp -p") and "anubee-bak" in c for c in su), "backup taken first")
        new = policy_xml(f).decode()
        check(ADMIN not in new and "other.pkg/other.pkg.Adm" in new and new.count("<admin ") == 1,
              f"only the matching admin removed: {new!r}")
        i_cp = next(i for i, c in enumerate(su) if c.startswith("cp -p") and ".new" in c)
        i_mv = next(i for i, c in enumerate(su) if c.startswith("mv "))
        check(i_cp < i_mv and f.st["moves"] == 1, "built as .new then moved over the original")
        check(any(PX + ".new" not in k for k in f.st["fs"]) and not [k for k in f.st["fs"] if k != PX and k != PX + ".anubee-bak"],
              f"temp files removed: {sorted(f.st['fs'])}")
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
        check(rc == 5 and f.st["moves"] == 0 and not any("device_policies" in c for c in f.calls_of("su")),
              f"bad component name: no xml touched: {rc}")
        check(not any(c.startswith("reboot") for c in f.calls_of("su")), "no reboot offered")
        f = admin_phone(policy="not xml at all <<<")
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and f.st["moves"] == 0, f"unparseable policy file is left alone: {rc}")
        f = admin_phone(policy=POLICY.replace(f'<admin name="{ADMIN}">', f'<admin name="{ADMIN}x">'))
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and f.st["moves"] == 0, f"admin not in the file: nothing written: {rc}")


def test_clean_root_route_quarantine_failure_refuses_edit_and_reboot():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone(quarantine_ok=False)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc != 0 and f.st["moves"] == 0 and not any(c.startswith("reboot") for c in f.calls_of("su")),
              f"package still enabled: no edit, no reboot: {rc}")


def test_clean_reboot_then_jail_failure_is_not_zero():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone()
        f.script.insert(0, ("su", r"JAIL_OK", lambda c: "JAIL_FAIL\n" if f.st["rebooted"] else "JAIL_OK\n"))
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and "jail" in err, f"jail unverified after the reboot -> 5: {rc} {err}")


def test_clean_dpm_success_uninstalls_without_reboot():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone(dpm_ok_on=2)      # cleanup's dpm fails, the root route's own dpm try works
        asked = answers({"reboot": "y"})
        rc, out, err = run_clean(cfg, f, ask=asked)
        check(rc == 0 and f.st["packages"] == {"package:com.android.chrome"}, f"uninstalled after dpm worked: {rc} {err}")
        check(not any(c.startswith("reboot") for c in f.calls_of("su")) and not any("reboot" in p for p in asked.seen),
              "no reboot prompt")
        check(f.st["moves"] == 0, "policy file untouched")


def test_clean_abx_policy_converted_and_edited():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone(abx=True)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        data = policy_xml(f)
        check(rc == 0 and data.startswith(b"ABX") and ADMIN.encode() not in data and b"other.pkg" in data,
              f"abx converted, edited, converted back: {rc} {data[:40]!r} {err}")
        su = f.calls_of("su")
        check(any(c.startswith("abx2xml") for c in su) and any(c.startswith("xml2abx") for c in su), "converters used")
        f = admin_phone(abx=True, tools=False)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and f.st["moves"] == 0 and policy_xml(f).startswith(b"ABX") and ADMIN.encode() in policy_xml(f)
              and "abx2xml" in err and not any(c.startswith("reboot") for c in f.calls_of("su")),
              f"abx without converters: refused with a clear message: {rc} {err}")


def test_clean_policy_write_interrupted_leaves_original():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        for kw in ({"cat_new_ok": False}, {"stage_rc": 1}):
            f = admin_phone(**kw)
            orig = policy_xml(f)
            rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
            check(rc == 5 and policy_xml(f) == orig and f.st["moves"] == 0, f"{kw}: original intact, no move: {rc}")
            check(sorted(f.st["fs"]) == sorted([PX, PX + ".anubee-bak"]) or sorted(f.st["fs"]) == [PX],
                  f"{kw}: .new/.edit removed: {sorted(f.st['fs'])}")
            check(not any(c.startswith("reboot") for c in f.calls_of("su")), f"{kw}: no reboot")
        f = admin_phone(corrupt_mv=1)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and policy_xml(f) == POLICY.encode() and not any(c.startswith("reboot") for c in f.calls_of("su")),
              f"hash mismatch after the move: backup restored, no reboot: {rc} {policy_xml(f)[:30]!r}")


def test_clean_restore_that_does_not_verify_is_loud():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone(corrupt_mv=99)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and "MANUAL RECOVERY" in err and PX + ".anubee-bak" in err, f"loud manual recovery: {rc} {err}")
        check(not any(c.startswith("reboot") for c in f.calls_of("su")), "no reboot")
        su = f.calls_of("su")
        check(sum(c.startswith("mv ") for c in su) == 2 and any(c.startswith("cp -p") and "anubee-bak" in c.split("&&")[0]
              and ".new" in c for c in su), "restore mirrors the forward path (cp -p bak .new, mv)")
        f = admin_phone(corrupt_mv=1)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check("MANUAL" not in err and "restored and verified" in err and policy_xml(f) == POLICY.encode(),
              f"verified restore says so: {err}")


def test_clean_restorecon_failure_is_loud_rc5():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone(restorecon_ok=False)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and "restorecon" in err, f"restorecon failure -> loud + 5: {rc} {err}")


def test_clean_abx_bad_readback_blocks_the_move():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = admin_phone(abx=True, bad_readback=True)
        rc, out, err = run_clean(cfg, f, ask=answers({"reboot": "y"}))
        check(rc == 5 and f.st["moves"] == 0 and ADMIN.encode() in policy_xml(f), f"readback mismatch: no move: {rc} {err}")


def test_stop_tracer_checks_comm_before_signalling():
    cfg = LabConfig()
    f = make_phone()
    f.st.update(alive=True, started=True, comm="other")      # the pidfile's pid now belongs to something else
    stuck = runmod.stop_tracer(f, cfg, Clock())
    sig = [c for c in f.calls_of("su") if "kill -INT" in c and "/proc/" in c]
    check(len(sig) == 1 and sig[0].index("/proc/$p/comm") < sig[0].index("'mod' 'mark' 'stop'") < sig[0].index("kill -INT"),
          f"one command: comm check, then mark, then kill: {sig}")
    check("= anubee" in sig[0], "compares comm to anubee")
    check(f.st["alive"] and stuck, "stale pidfile: nothing signalled, pidof decides (still running -> stuck)")
    check(not any("kill -0" in c for c in f.calls_of("su")), "no waiting on a stale pid")
    f = make_phone()
    f.st.update(alive=True, started=True)
    stuck = runmod.stop_tracer(f, cfg, Clock())
    check(not f.st["alive"] and not stuck, "a real anubee pid: normal stop")


def test_collect_run_dir_is_private():
    with tempfile.TemporaryDirectory() as d:
        os.umask(0o022)
        f = make_phone()
        cfg = LabConfig()
        rd = Path(d) / "new" / "run"
        runmod.collect_run(f, cfg, rd, d, [], lambda m: None, [])
        check((rd.stat().st_mode & 0o777) == 0o700, f"new run dir 0700: {oct(rd.stat().st_mode)}")
        old = Path(d) / "old"
        old.mkdir(mode=0o755)
        os.chmod(old, 0o755)
        runmod.collect_run(f, cfg, old, d, [], lambda m: None, [])
        check((old.stat().st_mode & 0o777) == 0o700, "existing run dir chmod 0700")


def test_clean_survives_sigkill_collects_nothing():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = dirty_phone(stuck=True)
        f.st.update(alive=True, started=True)
        f.script.insert(0, ("su", r"kill -9", ""))
        rc, out, err = run_clean(cfg, f)
        calls = [c for _, c in f.calls]
        check(rc == 6, f"tracer survives -9 -> 6: {rc} {err}")
        check(not any("rm -rf" in c or "pm uninstall" in c for c in calls) and not any("cat '" in c and "run.jsonl'" in c for c in calls),
              "nothing collected, deleted or uninstalled")
        check(any("pm disable-user" in c for c in calls), "sample quarantined")


def test_clean_no_rm_when_phone_unreachable():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = dirty_phone()
        f.script.insert(0, ("state", r"", lambda c: "offline" if f.st.get("pulled") else "device"))
        f.script.insert(0, ("exec_out", r"tar", lambda c: f.st.update(pulled=True) or (b"", 0)))
        f.st["payloads"] = {}
        f.st["payloads"] = {"a.bin": b"x"}
        f.script.insert(0, ("exec_out", r"tar", lambda c: f.st.update(pulled=True) or (make_tar(f.st["payloads"]), 0)))
        rc, out, err = run_clean(cfg, f)
        check(not any("rm -rf" in c for _, c in f.calls) and rc != 0, f"no rm -rf while the phone is not 'device': {rc}")


def test_clean_error_is_a_clear_exit():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = dirty_phone()
        f.script.insert(0, ("shell", r"pm uninstall", lambda c: (_ for _ in ()).throw(RuntimeError("adb exploded"))))
        rc, out, err = run_clean(cfg, f)
        check(rc == 5 and "adb exploded" in err and "Traceback" not in err, f"error -> clear exit 5: {rc} {err}")


def test_clean_removes_stale_credential_file():
    with tempfile.TemporaryDirectory() as d:
        cfg = lab(Path(d))
        clean_baseline(Path(d), cfg)
        f = dirty_phone()
        f.st["cred"] = True
        rc, out, err = run_clean(cfg, f)
        check(any("rm -f" in c and "hotspot.cred" in c for c in f.calls_of("su")) and "credential" in err,
              f"stale cred removed with a warning: {err}")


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
        for argv in (["mod", "lab", "setup"], ["mod", "lab", "relearn", "com.a.b"], ["mod", "lab", "clean", "--discard"], ["mod", "lab", "report", "/x/y"]):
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
        captured(cli.main, ["mod", "lab", "detonate", "a" * 64], adb=object())
        check(seen.get("ks_pass") == KS, f"stored keystore secret reaches detonate: {sorted(seen)}")
        cli.config.read_secret = lambda name, dir=None: None
        seen.clear()
        captured(cli.main, ["mod", "lab", "detonate", "a" * 64], adb=object())
        check("ks_pass" not in seen, "no secret: run.py default applies")
    finally:
        cli.runmod.detonate, cli.config.read_secret, cli.config.load = saved


def main():
    test_detonate_passes_stored_keystore_secret()
    test_setup_reports_missing_tools_in_one_line()
    test_setup_installs_jail_and_boot_hook()
    test_setup_builds_the_host_for_the_chosen_mode()
    test_setup_keeps_an_existing_keystores_password()
    test_setup_router_needs_a_typed_attestation()
    test_setup_creates_the_lab_keystore_once()
    test_setup_fills_an_empty_python_win()
    test_setup_warns_on_an_unclear_watchdog_probe()
    test_setup_stops_when_the_package_list_is_unreadable()
    test_setup_baseline_gate()
    test_setup_never_echoes_key()
    test_setup_removes_cred_file_when_join_fails()
    test_setup_stops_when_lab_dir_cannot_be_created()
    test_setup_does_not_start_a_second_watchdog()
    test_stop_tracer_checks_comm_before_signalling()
    test_collect_run_dir_is_private()
    test_setup_removes_stale_credential_file()
    test_setup_rejects_ipv6_lab_ip()
    test_setup_jail_failure_stops_before_join()
    test_relearn_writes_device_layer()
    test_relearn_refuses_an_unclean_phone()
    test_relearn_refuses_when_preflight_fails()
    test_clean_restores_baseline()
    test_clean_needs_baseline_and_a_phone()
    test_clean_collect_failure_keeps_everything()
    test_clean_discard_is_explicit()
    test_clean_kills_a_running_tracer()
    test_clean_root_route_removes_admin_after_reboot()
    test_clean_root_route_never_reboots_without_ask()
    test_clean_root_route_refuses_bad_component_and_odd_xml()
    test_clean_root_route_quarantine_failure_refuses_edit_and_reboot()
    test_clean_reboot_then_jail_failure_is_not_zero()
    test_clean_dpm_success_uninstalls_without_reboot()
    test_clean_abx_policy_converted_and_edited()
    test_clean_policy_write_interrupted_leaves_original()
    test_clean_restore_that_does_not_verify_is_loud()
    test_clean_restorecon_failure_is_loud_rc5()
    test_clean_abx_bad_readback_blocks_the_move()
    test_clean_survives_sigkill_collects_nothing()
    test_clean_no_rm_when_phone_unreachable()
    test_clean_error_is_a_clear_exit()
    test_clean_removes_stale_credential_file()
    test_report_rebuilds_with_merged_profile()
    test_cli_wires_the_four()
    print(f"test_setup: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
