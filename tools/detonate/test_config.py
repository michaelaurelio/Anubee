#!/usr/bin/env python3
# Self-asserting tests for the lab config + owner-only secrets.
# Run: python3 tools/detonate/test_config.py  (no pytest dependency)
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


def main():
    test_defaults_when_missing()
    test_roundtrip()
    test_unknown_keys_rejected()
    test_secret_mode_0600_and_never_in_repr()
    print(f"test_config: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
