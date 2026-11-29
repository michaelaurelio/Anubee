#!/usr/bin/env python3
# Self-asserting tests for the lab config + owner-only secrets.
# Run: python3 tools/detonate/test_config.py  (no pytest dependency)
import contextlib
import io
import json
import os
import stat
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from anubee_host import config  # noqa: E402

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


def test_defaults_when_missing():
    with tempfile.TemporaryDirectory() as d:
        cfg = config.load(os.path.join(d, "nope.json"))
        check(cfg.lab_ip == "192.168.137.1", "lab_ip default")
        check(cfg.wifi_if == "wlan0" and cfg.ssid == "", "wifi defaults")
        check(cfg.hotspot_mode == "windows", "hotspot default")
        check(cfg.dev_dir == "/data/local/tmp/lab", "dev_dir")
        check(cfg.anubee_path == "/data/local/tmp/anubee", "anubee_path")
        check(cfg.python_win == "", "python_win")
        home = os.path.expanduser("~/anubee-lab")
        check(cfg.runs_dir == home + "/runs", "runs_dir expanded")
        check(cfg.keystore == home + "/lab.keystore", "keystore expanded")
        check(cfg.fakenet_log == home + "/fakenet.jsonl", "fakenet_log expanded")
        check(cfg.profile_dir == home, "profile_dir expanded")


def test_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "sub", "lab.json")
        cfg = config.LabConfig(ssid="labnet", hotspot_mode="router", runs_dir=os.path.join(d, "r"))
        config.save(cfg, p)
        check(config.load(p) == cfg, "roundtrip equal")
        check(json.load(open(p))["ssid"] == "labnet", "JSON on disk")
        check(not [f for f in os.listdir(os.path.dirname(p)) if f != "lab.json"], "no temp left over")
        with open(p, "w") as f:
            json.dump({"runs_dir": "~/x"}, f)
        check(config.load(p).runs_dir == os.path.expanduser("~/x"), "tilde expanded at load")


def test_router_attestation_roundtrip_and_types():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "lab.json")
        check(config.LabConfig().router_attested is False, "not attested by default")
        cfg = config.LabConfig(router_attested=True, router_attested_at="2026-11-29T10:00:00")
        config.save(cfg, p)
        check(config.load(p).router_attested is True and json.load(open(p))["router_attested"] is True, "stored as a JSON true")
        for bad in ({"router_attested": "yes"}, {"router_attested_at": True}):
            with open(p, "w") as f:
                json.dump(bad, f)
            try:
                config.load(p)
                check(False, f"{bad} accepted")
            except ValueError:
                check(True, "wrong type rejected")


def test_unknown_keys_rejected():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "lab.json")
        with open(p, "w") as f:
            json.dump({"ssdi": "x"}, f)
        try:
            config.load(p)
            check(False, "expected ValueError")
        except ValueError as e:
            check("ssdi" in str(e), "error names the key")


def test_secret_mode_0600_and_never_in_repr():
    with tempfile.TemporaryDirectory() as d:
        sec = "s3cr3t-VALUE-xyz"
        path = config.store_secret("hotspot", sec + "\n", dir=d)
        check(oct(stat.S_IMODE(os.stat(path).st_mode)) == "0o600", "file 0600")
        check(oct(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode)) == "0o700", "dir 0700")
        check(str(path) == os.path.join(d, "secrets", "hotspot"), "path layout")
        cfg = config.LabConfig()
        check(sec not in repr(cfg) and sec not in str(cfg), "no secret in cfg repr")
        check(config.read_secret("hotspot", dir=d) == sec, "read strips one newline")
        check(config.read_secret("missing", dir=d) is None, "missing -> None")
        config.store_secret("hotspot", "second", dir=d)
        check(oct(stat.S_IMODE(os.stat(path).st_mode)) == "0o600", "overwrite stays 0600")
        check(config.read_secret("hotspot", dir=d) == "second", "overwrite value")
        for bad in ("../x", "a/b", ""):
            try:
                config.store_secret(bad, sec, dir=d)
                check(False, f"bad name {bad!r} accepted")
            except ValueError as e:
                check(sec not in str(e), "no secret in error")


def test_existing_secrets_dir_hardening():
    with tempfile.TemporaryDirectory() as d:
        sd = os.path.join(d, "secrets")
        os.mkdir(sd)
        os.chmod(sd, 0o777)
        config.store_secret("k", "v", dir=d)
        check(oct(stat.S_IMODE(os.stat(sd).st_mode)) == "0o700", "loose dir tightened to 0700")
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as tgt:
        os.symlink(tgt, os.path.join(d, "secrets"))
        try:
            config.store_secret("k", "TOPSECRET", dir=d)
            check(False, "symlinked dir accepted")
        except ValueError as e:
            check("secrets" in str(e) and "TOPSECRET" not in str(e), "error names dir, not value")
        check(os.listdir(tgt) == [], "nothing written to link target")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            r = config.read_secret("k", dir=d)
        check(r is None and err.getvalue() != "", "read refuses symlinked dir with note")
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as tgt:
        config.store_secret("real", "x", dir=d)
        with open(os.path.join(tgt, "f"), "w") as f:
            f.write("LEAK")
        os.symlink(os.path.join(tgt, "f"), os.path.join(d, "secrets", "ln"))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            r = config.read_secret("ln", dir=d)
        check(r is None and err.getvalue() != "", "read refuses symlinked file with note")
        check(config.read_secret("real", dir=d) == "x", "regular file still read")


def test_load_type_checks():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "lab.json")
        for bad in (None, 5, ["a"]):
            with open(p, "w") as f:
                json.dump({"ssid": bad}, f)
            try:
                config.load(p)
                check(False, f"{bad!r} accepted")
            except ValueError as e:
                check("ssid" in str(e), f"error names key for {bad!r}")


def test_fsync_before_replace():
    calls = []
    real_fsync, real_replace = os.fsync, os.replace
    os.fsync = lambda fd: (calls.append("fsync"), real_fsync(fd))[1]
    os.replace = lambda a, b: (calls.append("replace"), real_replace(a, b))[1]
    try:
        with tempfile.TemporaryDirectory() as d:
            config.save(config.LabConfig(), os.path.join(d, "lab.json"))
            check(calls == ["fsync", "replace"], f"save fsync then replace: {calls}")
            calls.clear()
            config.store_secret("k", "v", dir=d)
            check(calls == ["fsync", "replace"], f"store_secret fsync then replace: {calls}")
    finally:
        os.fsync, os.replace = real_fsync, real_replace


def main():
    test_defaults_when_missing()
    test_roundtrip()
    test_router_attestation_roundtrip_and_types()
    test_unknown_keys_rejected()
    test_secret_mode_0600_and_never_in_repr()
    test_existing_secrets_dir_hardening()
    test_load_type_checks()
    test_fsync_before_replace()
    print(f"test_config: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
