#!/usr/bin/env python3
# Self-asserting tests for layered noise-profile merging.
# Run: python3 tools/detonate/test_profiles.py  (no pytest dependency)
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from anubee_host.profiles import build_base_profile, framework_key, merge_profiles  # noqa: E402

sys.path.insert(0, os.path.join(HERE, "..", "anubee-mcp"))
import mod_findings  # noqa: E402

BASE = os.path.join(HERE, "profiles", "base-android-16.json")
LAB_RUNS = os.path.expanduser("~/anubee-lab/runs")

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


def test_framework_key_filter():
    keep = [("binder", "android.app.IActivityManager.attachApplication"),
            ("binder", "android.gui.ISurfaceComposer.#2"),
            ("binder", "com.android.internal.view.IInputMethodManager.addClient"),
            ("file", "/system/lib64/libc.so"), ("file", "/apex/com.android.art/lib64/libart.so"),
            ("file", "/dev/binder"), ("exec", "ls -l /system"), 
            ("prop", "ro.build.version.sdk"), ("prop", "persist.sys.timezone"), ("prop", "sys.boot_completed"),
            ("prop", "ro.product.cpu.abi"), ("prop", "ro.product.first_api_level"), ("prop", "ro.build.version.release"),
            ("prop", "persist.sys.locale"), ("binder", "android.hardware.display.IDisplayManager.getDisplayInfo"),
            ("binder", "android.hardware.graphics.allocator.IAllocator.#4"), ("binder", "android.os.IUserManager.isUserUnlocked"),
            ("binder", "android.view.accessibility.IAccessibilityManager.getFocusColor"),
            ("binder", "android.content.pm.IPackageManager.hasSystemFeature"), ("binder", "android.gui.ISurfaceComposer.#2")]
    drop = [("binder", "com.vendorco.hub.IThing.#1"), ("binder", "com.google.android.gms.common.internal.IGmsServiceBroker.#46"),
            ("binder", "org.chromium.base.process_launcher.IChildProcessService.#1"),
            ("binder", "android.app.IActivityManager.x0123456789abcdef0123"),
            ("file", "/vendor/lib64/x.so"), ("file", "/system/vendor/lib64/x.so"), ("file", "/system_ext/x"),
            ("file", "/odm/etc/x"), ("file", "/product/app/x.apk"), ("file", "/data/data/<pkg>/x"),
            ("file", "/storage/emulated/0/x"), ("file", "/system/lib64/libfoo_oem.so"),
            ("file", "/proc/cpuinfo"), ("file", "/proc/self/status"),
            ("exec", "su -c id"), ("exec", "which su"), ("exec", "frobnicate --x"), ("exec", "getprop ro.build.id"),
            ("binder", "android.view.IWindowSession.addToDisplayAsUser"),
            *[("binder", "android.content.pm.IPackageManager." + m) for m in
              ("getPackageInfo", "getApplicationInfo", "getServiceInfo", "getProviderInfo", "getPackagesForUid")],
            ("binder", "android.net.IConnectivityManager.getProxyForNetwork"), ("binder", "android.net.IConnectivityManager.x"),
            ("binder", "android.os.INetworkManagementService.setUidCleartextNetworkPolicy"),
            ("binder", "android.app.IActivityTaskManager.#3002"), ("binder", "android.content.pm.IPackageManager.#5"),
            ("binder", "android.view.accessibility.IAccessibilityManager.addClient"),
            ("binder", "android.os.IServiceManager.getService2"), ("binder", "android.os.IServiceManager.checkService2"),
            ("binder", "android.app.IActivityManager.checkPermissionForDevice"),
            ("binder", "android.hardware.acme.IFoo.#1"), ("binder", "android.os.IServiceManager.isDeclared"),
            ("binder", "com.android.internal.telephony.ITelephony.getImeiForSlot"),
            ("binder", "android.telephony.ISub.getSubscriberId"), ("binder", "android.os.INewThing.foo"),
            ("exec", "sh -c id"), ("exec", "/system/bin/sh -c su"), ("exec", "cat /data/x"), ("exec", "ls /sdcard"),
            ("exec", "ls /storage/emulated/0"), ("exec", "sed -i x"), ("exec", "toybox ls"), ("exec", "toolbox ls"),
            ("prop", "persist.sys.foo.bar"), ("prop", "ro.build.host"), ("prop", "ro.build.user"), ("prop", "ro.build.description"),
            ("prop", "ro.build.display.id"), ("prop", "ro.boot.hardware.revision"), ("prop", "ro.config.something"),
            ("prop", "sys.unknown.thing"), ("prop", "ro.product.cpu.abi.evil.x.vendor"),
            ("net", "tcp example.org"), ("net", "udp 10.0.0.1:53"),
            ("prop", "ro.vendorco.feature"), ("prop", "ro.product.model"), ("prop", "ro.product.vendor.name"),
            ("prop", "ro.boot.serialno"), ("prop", "ro.serialno"), ("prop", "ro.magisk.x"), ("prop", "persist.sys.xposed"),
            ("prop", "persist.sys.oem.thing"), ("prop", "persist.vendor.x"), ("prop", "sys.odm.x"),
            ("prop", "ro.somenewns.x"), ("prop", "ro.build.aa:bb:cc:dd:ee:ff"),
            ("perm", "permission android.permission.CAMERA -> granted"), ("proc", "exit signal 9"),
            ("a11y", "x y"), ("dexload", "x y z")]
    for s, k in keep:
        check(framework_key(s, k), f"keep {s} {k}")
    for s, k in drop:
        check(not framework_key(s, k), f"drop {s} {k}")


_NEVER_BASE = ["android.content.IContentProvider.QUERY", "android.content.IContentProvider.CALL",
               "android.content.IContentProvider.OPEN_TYPED_ASSET_FILE", "android.content.IContentProvider.anything",
               "android.content.IBulkCursor.GET_CURSOR_WINDOW", "android.content.IBulkCursor.CLOSE",
               "android.app.IActivityManager.getContentProvider", "android.content.pm.IPackageManager.notifyDexLoad"]


def test_content_and_dexload_denied():
    for k in _NEVER_BASE:
        check(not framework_key("binder", k), f"framework_key rejects {k}")
    check(framework_key("binder", "android.app.IActivityManager.attachApplication"), "other binder keys still kept")
    _, p = _shipped()
    left = [k for k in p["keys"] if k.split("\t", 1)[1] in _NEVER_BASE]
    check(not left, f"shipped base has none of them: {left}")


def _run(root, name, pkg, keys):
    d = os.path.join(root, name)
    os.makedirs(d)
    with open(os.path.join(d, "meta.txt"), "w") as f:
        f.write(f"package={pkg}\n")
    with open(os.path.join(d, "run.jsonl"), "w") as f:
        f.write(json.dumps({"type": "perm_change", "package": pkg, "category": "installed", "name": "installed",
                            "change": "baseline", "new": "yes"}) + "\n")
        for iface, m in keys:
            f.write(json.dumps({"type": "binder_api", "interface": iface, "method": m}) + "\n")
    return os.path.join(d, "run.jsonl")


def test_build_base_profile():
    with tempfile.TemporaryDirectory() as t:
        common = [("android.app.IActivityManager", "attachApplication"), ("com.vendorco.IHub", "x")]
        paths = [_run(t, "20260101-000001-baseline-alpha-aaaaaaaa", "org.example.alpha", common + [("android.os.IA", "only1")]),
                 _run(t, "20260101-000002-baseline-alpha-bbbbbbbb", "org.example.alpha", common),
                 _run(t, "20260101-000003-baseline-beta-cccccccc", "org.example.beta", common),
                 _run(t, "20260101-000004-baseline-gamma-dddddddd", "org.example.gamma", common)]
        p = build_base_profile(paths, "16", min_apps=2)
        check(p["version"] == 1 and p["android"] == "16" and p["reviewed"] is True, "base profile header")
        check(p["built_from"] == 3, f"one run per app, built_from {p['built_from']}")
        check(p["apps"] == ["baseline-1", "baseline-2", "baseline-3"], f"generic app labels {p['apps']}")
        check(p["min_apps"] == 2, "min_apps kept")
        check(list(p["keys"]) == ["binder\tandroid.app.IActivityManager.attachApplication"], f"keys {list(p['keys'])}")
        check(p["keys"]["binder\tandroid.app.IActivityManager.attachApplication"] == 3, "count per app")
        blob = json.dumps(p)
        check("alpha" not in blob and "beta" not in blob and "org.example" not in blob and "vendorco" not in blob,
              "no app names, packages or vendor in output")
        newest = build_base_profile(paths, "16", min_apps=1)
        check("binder\tandroid.os.IA.only1" not in newest["keys"], "older duplicate run of an app is dropped")


def _shipped():
    with open(BASE, encoding="utf-8") as f:
        text = f.read()
    return text, json.loads(text)


def test_shipped_base_passes_filter():
    _, p = _shipped()
    check(p.get("version") == 1 and p.get("android") == "16" and p.get("reviewed") is True, "shipped header")
    check(isinstance(p.get("built_from"), int) and p["built_from"] >= 1, "built_from count")
    check(len(p["keys"]) > 0, "shipped base has keys")
    bad = [k for k in p["keys"] if not framework_key(*k.split("\t", 1))]
    check(not bad, f"every key passes framework_key: {bad[:3]}")
    check(all(re.fullmatch(r"baseline-\d+", a) for a in p["apps"]), "generic app labels only")


def test_shipped_base_privacy():
    text, p = _shipped()
    # words assembled so this file never spells them out
    vendor = re.compile("|".join(["desk" + "clock", "trans" + "sion", "infi" + "nix", "media" + "tek", "mt" + "k",
                                  r"vendor", r"\bodm\b", r"\boem\b", r"system_ext", "google", "chromium"]), re.I)
    check(not vendor.search(text), "no vendor name or deny segment anywhere in the shipped file")
    if os.path.isdir(LAB_RUNS):
        for d in os.listdir(LAB_RUNS):
            if "-baseline-" not in d:
                continue
            parts = d.split("-baseline-", 1)[1].rsplit("-", 1)
            if parts and parts[0]:
                lab = parts[0]  # short generic words ("app") legitimately occur inside android.app.*
                check(f"baseline-{lab}" not in text and f'"{lab}"' not in text and (len(lab) < 6 or lab not in text),
                      "no baseline app label in the shipped file")
            try:
                with open(os.path.join(LAB_RUNS, d, "meta.txt"), encoding="utf-8") as f:
                    for line in f:
                        if line.startswith("package=") and len(line.strip()) > 8:
                            check(line.strip()[8:] not in text, "no baseline package in the shipped file")
            except OSError:
                pass


def test_shipped_base_never_hide_clean():
    _, p = _shipped()
    hit = [k for k in p["keys"] if mod_findings.never_hidden(*k.split("\t", 1))]
    check(not hit, f"no never-hide key in the shipped base: {hit[:3]}")
    prof = mod_findings.load_profile(BASE)
    check(prof["min_apps"] >= 1, "loads as an ordinary profile")


test_merge_profiles()
test_framework_key_filter()
test_build_base_profile()
test_shipped_base_passes_filter()
test_shipped_base_privacy()
test_shipped_base_never_hide_clean()
test_content_and_dexload_denied()
print(f"test_profiles: {checks} checks, {failures} failures")
sys.exit(1 if failures else 0)
