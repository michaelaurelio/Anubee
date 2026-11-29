# SPDX-License-Identifier: GPL-2.0
"""Layered noise profiles: a base Android layer plus a device layer become one
profile. Stdlib only; the format is the mod run view's profile (version 1)."""
import json
import os
from pathlib import Path

PROFILE_VERSION = 1


def merge_profiles(*profiles, name):
    """One profile whose keys are those noise in ANY input layer under that
    layer's own min_apps; apps are the ordered union. A layer of another
    version raises ValueError."""
    apps, keys = [], {}

    def num(x, what):
        if isinstance(x, bool) or not isinstance(x, (int, float)):
            raise ValueError(f"{what} {x!r} is not a number")
        return x
    for p in profiles:
        v = p.get("version")
        if isinstance(v, bool) or not isinstance(v, int) or v != PROFILE_VERSION:
            raise ValueError(f"profile version {v!r}, expected {PROFILE_VERSION}")
        for a in p.get("apps") or []:
            if a not in apps:
                apps.append(a)
        need = num(p.get("min_apps", 1), "min_apps")
        ks = p.get("keys", {})
        if not isinstance(ks, dict):
            raise ValueError("keys is not an object")
        for k, n in ks.items():
            if num(n, f"count of {k!r}") >= need:
                keys[k] = 1
    return {"version": PROFILE_VERSION, "name": name, "apps": apps, "min_apps": 1, "keys": keys}


# ---- shipped base profile: Android-framework keys only --------------------
# A base profile is shared, so every key must be the platform's own. The rule
# when unsure is to drop: a dropped key only means a little more noise, a kept
# one could hide behaviour or leak a device or app.
import math
import os
import re
import sys

_MOD_VIEW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "mod-view")
if _MOD_VIEW not in sys.path:
    sys.path.insert(0, _MOD_VIEW)
import mod_findings  # noqa: E402

# Partition / vendor segments: dotted, path or underscore-joined anywhere in a key.
_DENY = re.compile(r"(?<![a-z0-9])(vendor|odm|oem|product|system_ext)(?![a-z0-9])", re.I)
# A device-specific value embedded in a key: serial, MAC, IPv4, long hex, placeholders.
_EMBEDDED = re.compile(r"[0-9a-fA-F]{12,}|(?:[0-9a-fA-F]{2}:){3,}[0-9a-fA-F]{2}|\d+\.\d+\.\d+\.\d+|serial|fingerprint|<")
_FILE_ROOTS = ("/system/", "/apex/", "/dev/", "/proc/")
# Binder: an allowlist of interface namespaces. Anything else, and any key a
# denial below names, stays visible. Unresolved "#<code>" methods are kept only
# where they are plain graphics/display plumbing.
_BINDER_ALLOW = ("android.app.", "android.content.pm.", "android.view.", "android.gui.", "android.ui.",
                 "android.graphicsenv.", "android.hardware.graphics.", "android.hardware.display.IDisplayManager.",
                 "com.android.internal.view.", "com.android.internal.app.", "android.os.IUserManager.")
_BINDER_CODE_OK = ("android.gui.", "android.ui.", "android.graphicsenv.", "android.hardware.graphics.",
                   "android.hardware.display.IDisplayManager.")
# Calls that carry no authority or argument to tell benign from hostile, yet are how
# spyware reads SMS and contacts, draws overlays, probes packages or loads payloads.
_BINDER_NEVER = ("android.content.IContentProvider.", "android.content.IBulkCursor.", "android.net.IConnectivityManager.",
                 "android.os.INetworkManagementService.", "com.android.internal.telephony.", "android.telephony.")
_BINDER_NEVER_KEYS = frozenset(
    ["android.app.IActivityManager.getContentProvider", "android.content.pm.IPackageManager.notifyDexLoad",
     "android.view.IWindowSession.addToDisplayAsUser", "android.view.accessibility.IAccessibilityManager.addClient",
     "android.os.IServiceManager.getService2", "android.os.IServiceManager.checkService2",
     "android.app.IActivityManager.checkPermissionForDevice"]
    + ["android.content.pm.IPackageManager." + m for m in
       ("getPackageInfo", "getApplicationInfo", "getServiceInfo", "getProviderInfo", "getPackagesForUid")])
_BINDER_CODE = re.compile(r"\.#\d+$")
# Props: exact generic names or explicit sub-namespaces only.
_PROP_EXACT = frozenset(("persist.sys.timezone", "persist.sys.locale", "sys.boot_completed",
                         "ro.product.first_api_level", "ro.product.locale"))
_PROP_PREFIX = ("ro.build.version.", "ro.product.cpu.")
# Exec: read-only toybox commands. No shells, no wrappers, no mutators.
_TOYBOX = frozenset("""basename cat cmp cut date df dirname du echo false getprop grep head hostname ls md5sum
pidof ps readlink sha1sum sha256sum sleep sort stat tail test tr true uname uniq uptime wc whoami""".split())
_EXEC_PRIVATE = re.compile(r"/data\b|/sdcard\b|/storage\b")


def _framework_prop(key):
    return key in _PROP_EXACT or key.startswith(_PROP_PREFIX)


def framework_key(section, key):
    """True for a key made only of the Android platform's own names. Anything
    vendor, app or device specific, never-hide, or of an unknown section is False."""
    if not isinstance(key, str) or not key:
        return False
    probe = key.replace("ro.product.", "ro.p.", 1) if section == "prop" and _framework_prop(key) else key
    if _DENY.search(probe) or _EMBEDDED.search(key):
        return False
    if mod_findings.never_hidden(section, key):
        return False
    if section == "binder":
        if not key.startswith(_BINDER_ALLOW) or key.startswith(_BINDER_NEVER) or key in _BINDER_NEVER_KEYS:
            return False
        return key.startswith(_BINDER_CODE_OK) or not _BINDER_CODE.search(key)
    if section == "file":
        return key.startswith(_FILE_ROOTS)
    if section == "exec":
        words = key.split()
        return bool(words) and os.path.basename(words[0]) in _TOYBOX and not _EXEC_PRIVATE.search(key)
    if section == "prop":
        return _framework_prop(key)
    return False  # net, perm, proc, a11y, dexload and anything unknown stay out


_RUN_DIR = re.compile(r"^(\d{8}-\d{6})-(.+)-[0-9a-f]{8}$")


def _app_of(run_path):
    """(timestamp, app) from a run dir named <ts>-<family>-<sha8>."""
    d = os.path.basename(os.path.dirname(os.path.abspath(run_path)))
    m = _RUN_DIR.match(d)
    return (m.group(1), m.group(2)) if m else ("", d)


def build_base_profile(runs, android, min_apps=6):
    """Base profile from benign baseline run.jsonl paths: the newest run per app,
    framework keys only, kept when seen in >= min_apps apps. Apps are generic
    labels so the file carries no app or package name."""
    newest = {}
    for r in runs:
        ts, app = _app_of(r)
        if app not in newest or ts > newest[app][0]:
            newest[app] = (ts, r)
    paths = [newest[a][1] for a in sorted(newest)]
    raw = mod_findings.build_profile([(p, None) for p in paths], min_apps=min_apps)
    keys = {}
    for k, n in raw["keys"].items():
        section, _, key = k.partition("\t")
        if n >= min_apps and framework_key(section, key):
            keys[k] = n
    n = len(paths)
    return {"version": PROFILE_VERSION, "name": f"base Android {android}", "android": android, "built_from": n,
            "reviewed": True, "apps": [f"baseline-{i + 1}" for i in range(n)], "min_apps": min_apps, "keys": keys}


BASE_PROFILE = Path(__file__).resolve().parent.parent / "profiles" / "base-android-16.json"


def load_merged(profile_dir):
    """(profile, name, warnings): the base profile plus <profile_dir>/noise-device.json when it is readable."""
    layers = [json.loads(BASE_PROFILE.read_text())]
    name, warns = "base Android 16", []
    dev = Path(os.path.expanduser(str(profile_dir))) / "noise-device.json"
    if dev.exists():
        try:
            layers.append(json.loads(dev.read_text()))
            name += " + device layer"
        except ValueError as e:
            warns.append(f"device noise layer ignored: {e}")
    return merge_profiles(*layers, name=name), name, warns


def main(argv):
    """python3 -m anubee_host.profiles OUT.json RUN.jsonl... (Android release from
    the first run's meta.txt android=, else 16)."""
    import json
    out, runs = argv[0], argv[1:]
    android = "16"
    for r in runs:
        try:
            with open(os.path.join(os.path.dirname(r), "meta.txt"), encoding="utf-8") as f:
                for line in f:
                    if line.startswith("android=") and line.strip()[8:]:
                        android = line.strip()[8:]
        except OSError:
            pass
    prof = build_base_profile(runs, android)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(prof, f, indent=1, sort_keys=True)
        f.write("\n")
    by = {}
    for k in prof["keys"]:
        by.setdefault(k.split("\t", 1)[0], []).append(k.split("\t", 1)[1])
    for s in sorted(by):
        print(f"[{s}] {len(by[s])}")
        for k in sorted(by[s]):
            print("  " + k)


if __name__ == "__main__":
    main(sys.argv[1:])
