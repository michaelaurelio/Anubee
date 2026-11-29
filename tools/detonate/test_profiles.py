#!/usr/bin/env python3
# Self-asserting tests for layered noise-profile merging.
# Run: python3 tools/detonate/test_profiles.py  (no pytest dependency)
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from anubee_host.profiles import merge_profiles  # noqa: E402

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


def test_merge_profiles():
    base = {"version": 1, "apps": ["a", "b"], "min_apps": 2, "keys": {"exec\tx": 3, "exec\tlow": 1}}
    dev = {"version": 1, "apps": ["c"], "min_apps": 1, "keys": {"file\ty": 1}}
    m = merge_profiles(base, dev, name="base Android 16 + device layer")
    check(m["version"] == 1 and m["min_apps"] == 1, "merged is version 1, min_apps 1")
    check(m["keys"] == {"exec\tx": 1, "file\ty": 1}, f"keys {m['keys']}")
    check(m["apps"] == ["a", "b", "c"], f"apps union {m['apps']}")
    check(m["name"] == "base Android 16 + device layer", "name kept")
    m2 = merge_profiles(base, {"version": 1, "apps": ["a", "d"], "min_apps": 1, "keys": {}}, name="n")
    check(m2["apps"] == ["a", "b", "d"], "apps union keeps order, no duplicates")
    for bad in ({"version": 2, "apps": [], "min_apps": 1, "keys": {}}, {"apps": [], "keys": {}}):
        try:
            merge_profiles(base, bad, name="n")
            check(False, f"wrong version {bad.get('version')} should raise")
        except ValueError:
            check(True, "wrong version raises")
    z = merge_profiles({"version": 1, "min_apps": 0, "keys": {"k": 0}}, name="n")
    check(z["keys"] == {"k": 1} and z["apps"] == [], "min_apps 0 keeps every listed key")
    check(merge_profiles({"version": 1, "keys": {"k": 1}}, name="n")["keys"] == {"k": 1}, "missing min_apps defaults to 1")
    check(merge_profiles({"version": 1, "min_apps": 2}, name="n")["keys"] == {}, "missing keys is empty")
    for bad in ({"version": 1, "keys": {"k": None}}, {"version": 1, "keys": {"k": "3"}}, {"version": 1, "keys": {"k": True}},
                {"version": 1, "min_apps": "2", "keys": {}}, {"version": 1, "min_apps": None, "keys": {}}, {"version": 1, "keys": []}):
        try:
            merge_profiles(bad, name="n")
            check(False, f"bad counts {bad} should raise")
        except ValueError:
            check(True, "non-numeric counts raise ValueError")
        except Exception as e:
            check(False, f"{bad} raised {type(e).__name__}, not ValueError")
    check(merge_profiles(name="empty")["keys"] == {}, "no layers is an empty profile")


test_merge_profiles()
print(f"test_profiles: {checks} checks, {failures} failures")
sys.exit(1 if failures else 0)
