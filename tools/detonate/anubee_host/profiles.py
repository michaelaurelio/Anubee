# SPDX-License-Identifier: GPL-2.0
"""Layered noise profiles: a base Android layer plus a device layer become one
profile. Stdlib only; the format is the mod run view's profile (version 1)."""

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
