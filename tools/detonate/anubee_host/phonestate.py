"""What a sample can change on the phone: snapshot it, diff it, put it back, and
verify the phone matches the clean baseline stored by setup."""
import json
import os
import re
import tempfile
from pathlib import Path

from .adb import sh_quote

SECTIONS = ("packages", "device_admins", "accessibility", "notif_listeners",
            "default_sms", "default_home", "overlay_apps")
BASELINE_NAME = "baseline-state.json"
BASELINE_VERSION = 1
_ADMIN_RE = re.compile(r"admin=ComponentInfo\{[^}]*\}")
_COMP_RE = re.compile(r"^[A-Za-z0-9_.$]+/[A-Za-z0-9_.$]+$")
_PKG_RE = re.compile(r"^[A-Za-z0-9_.]+$")
MAX_ADDED_UNINSTALL = 25


def _lines(text):
    return sorted({l.strip() for l in text.splitlines() if l.strip()})


def _one(text):
    t = text.strip()
    return [t if t else "null"]


class Unknown(RuntimeError):
    """The phone did not answer clearly enough to describe its state."""


def _third_party(q) -> list:
    """The third-party packages. An empty `-3` reply is believed only when a non-empty full package list
    shows the phone was answering; otherwise the state is unknown (an adb hiccup looks like 'no apps')."""
    pk = [l for l in _lines(q("pm list packages -3")) if l.startswith("package:")]
    if pk:
        return pk
    if not any(l.startswith("package:") for l in _lines(q("pm list packages"))):
        raise Unknown("the phone's package list is empty or unreadable (pm list packages gave nothing)")
    return []


def snapshot(adb) -> dict:
    q = adb.shell
    return {
        "packages": _third_party(q),
        "device_admins": sorted(set(_ADMIN_RE.findall(q("dumpsys device_policy")))),
        "accessibility": _one(q("settings get secure enabled_accessibility_services")),
        "notif_listeners": _one(q("settings get secure enabled_notification_listeners")),
        "default_sms": _lines(q("cmd role get-role-holders android.app.role.SMS")),
        "default_home": _lines(q("cmd role get-role-holders android.app.role.HOME")),
        "overlay_apps": _lines(q("appops query-op SYSTEM_ALERT_WINDOW allow")),
    }


def format_snapshot(snap) -> str:
    out = []
    for s in SECTIONS:
        out.append(f"## {s}")
        out += snap.get(s, [])
    return "\n".join(out) + "\n"


def diff(before, after) -> dict:
    """{section: {"added": [...], "removed": [...]}} for the sections that differ."""
    out = {}
    for s in SECTIONS:
        b, a = set(before.get(s, [])), set(after.get(s, []))
        if a != b:
            out[s] = {"added": sorted(a - b), "removed": sorted(b - a)}
    return out


def format_diff(d) -> str:
    out = []
    for s, ch in d.items():
        out.append(f"## {s}")
        out += [f"< {x}" for x in ch["removed"]] + [f"> {x}" for x in ch["added"]]
    return "\n".join(out) + ("\n" if out else "")


def _restore_setting(adb, key, before_val, after_val):
    if before_val == after_val:
        return
    if before_val == "null":
        adb.shell(f"settings delete secure {key}")
    else:
        adb.shell(f"settings put secure {key} {sh_quote(before_val)}")


def cleanup(adb, pkg, before, after) -> list:
    """Undo what the run changed, then uninstall the sample and anything it installed.
    Returns warnings; never raises on a phone-side failure."""
    warnings = []
    ch = diff(before, after)
    if pkg and _PKG_RE.match(pkg):
        adb.shell(f"am force-stop {sh_quote(pkg)}")
    # Device admins first: an admin app can't be uninstalled.
    for a in ch.get("device_admins", {}).get("added", []):
        comp = a[len("admin=ComponentInfo{"):-1]
        if not _COMP_RE.match(comp):
            warnings.append(f"device admin with an odd name left alone: {a}")
            continue
        out = adb.su(f"dpm remove-active-admin --user 0 {sh_quote(comp)} && echo OK")
        if "OK" not in out:
            adb.su(f"pm disable-user --user 0 {sh_quote(comp.split('/')[0])}")
            warnings.append(f"could not remove device admin {comp} (disabled the package instead)")
    b_acc, a_acc = before.get("accessibility", ["null"])[0], after.get("accessibility", ["null"])[0]
    _restore_setting(adb, "enabled_accessibility_services", b_acc, a_acc)
    if b_acc != a_acc and b_acc == "null":
        adb.shell("settings put secure accessibility_enabled 0")
    _restore_setting(adb, "enabled_notification_listeners",
                     before.get("notif_listeners", ["null"])[0], after.get("notif_listeners", ["null"])[0])
    for sec, role in (("default_sms", "android.app.role.SMS"), ("default_home", "android.app.role.HOME")):
        if sec in ch:
            old = before.get(sec, [])
            if len(old) == 1 and _PKG_RE.match(old[0]):
                adb.shell(f"cmd role add-role-holder --user 0 {role} {sh_quote(old[0])}")
            else:
                warnings.append(f"{sec} changed and could not be restored (was {old or 'none'})")
    added = [p[len("package:"):] for p in ch.get("packages", {}).get("added", [])]
    if len(added) > MAX_ADDED_UNINSTALL:
        warnings.append(f"{len(added)} packages appeared; refusing a mass uninstall, remove them by hand")
        added = []
    targets = []
    for p in ([pkg] if pkg else []) + added:
        if p and p not in targets:
            targets.append(p)
    for p in targets:
        if not _PKG_RE.match(p):
            warnings.append(f"package with an odd name not uninstalled: {p!r}")
            continue
        if "Success" not in adb.shell(f"pm uninstall {sh_quote(p)}"):
            warnings.append(f"could not uninstall {p} (remove it by hand)")
    return warnings


def quarantine(adb, pkg) -> list:
    """When evidence could not be collected: stop the sample and disable it, never uninstall it."""
    if not pkg or not _PKG_RE.match(pkg):
        return [f"cannot quarantine a package with an odd or unknown name: {pkg!r}"]
    adb.shell(f"am force-stop {sh_quote(pkg)}")
    out = adb.su(f"pm disable-user --user 0 {sh_quote(pkg)}")
    if "disabled" not in out:
        return [f"could not disable {pkg} (reply: {' '.join(out.split())[:120]!r}): stop it by hand"]
    return []


def is_clean(adb, baseline) -> tuple:
    """(clean, issues): the live phone against the stored clean baseline.
    Fails closed: a phone adb does not report as 'device' is never clean."""
    if adb.state() != "device":
        return (False, ["the phone is not reachable over adb (state is not 'device')"])
    try:
        now = snapshot(adb)
    except Unknown as e:
        return (False, [str(e)])
    issues = []
    for s, ch in diff(baseline, now).items():
        if ch["added"]:
            issues.append(f"{s}: new {', '.join(ch['added'][:10])}")
        if ch["removed"]:
            issues.append(f"{s}: gone {', '.join(ch['removed'][:10])}")
    return (not issues, issues)


def save_baseline(profile_dir, snap) -> Path:
    p = Path(os.path.expanduser(str(profile_dir))) / BASELINE_NAME
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".baseline-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"version": BASELINE_VERSION, "sections": {s: list(snap.get(s, [])) for s in SECTIONS}},
                      f, indent=1, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return p


def load_baseline(profile_dir):
    """The stored sections dict, or None when setup has not written one. ValueError if unreadable."""
    p = Path(os.path.expanduser(str(profile_dir))) / BASELINE_NAME
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text())
        if data.get("version") != BASELINE_VERSION:
            raise ValueError(f"version {data.get('version')!r}")
        secs = data["sections"]
        return {s: [str(x) for x in secs[s]] for s in SECTIONS}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise ValueError(f"{p}: unreadable baseline ({e})")
