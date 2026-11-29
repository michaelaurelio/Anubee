#!/usr/bin/env python3
# Self-asserting tests for phone state: snapshot, diff, cleanup, is_clean, baseline.
# Run: python3 tools/detonate/test_phonestate.py  (no pytest dependency)
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "testdata"))
from anubee_host import phonestate  # noqa: E402
from phonesim import PKG, make_phone  # noqa: E402

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


def test_snapshot_sections():
    f = make_phone(admins=["ComponentInfo{a.b/a.b.Adm}"], overlay=["x: allow"])
    s = phonestate.snapshot(f)
    check(set(s) == set(phonestate.SECTIONS), f"all sections: {sorted(s)}")
    check(s["packages"] == ["package:com.android.chrome"] and s["accessibility"] == ["null"]
          and s["device_admins"] == ["admin=ComponentInfo{a.b/a.b.Adm}"] and s["default_home"] == ["com.launcher"],
          f"parsed: {s}")


def test_diff():
    a = {"packages": ["package:a"], "accessibility": ["null"]}
    b = {"packages": ["package:a", "package:b"], "accessibility": ["x/y"]}
    d = phonestate.diff(a, b)
    check(d == {"packages": {"added": ["package:b"], "removed": []},
                "accessibility": {"added": ["x/y"], "removed": ["null"]}}, f"diff {d}")
    check(phonestate.diff(a, a) == {}, "identical -> empty")
    check("> package:b" in phonestate.format_diff(d), "format_diff lines")


def test_cleanup_removes_added_admin_and_packages():
    f = make_phone(packages={"package:com.android.chrome", f"package:{PKG}", "package:com.dropped.helper"},
                   admins=[f"ComponentInfo{{{PKG}/{PKG}.Adm}}"], a11y=f"{PKG}/{PKG}.Svc", notif=f"{PKG}/{PKG}.Nls")
    before = {"packages": ["package:com.android.chrome"], "device_admins": [], "accessibility": ["null"],
              "notif_listeners": ["null"], "default_sms": ["com.sms"], "default_home": ["com.launcher"], "overlay_apps": []}
    after = phonestate.snapshot(f)
    w = phonestate.cleanup(f, PKG, before, after)
    check(w == [], f"no warnings: {w}")
    check(f.st["packages"] == {"package:com.android.chrome"}, f"sample and dropped helper uninstalled: {f.st['packages']}")
    check(f.st["admins"] == [] and f.st["a11y"] == "null" and f.st["notif"] == "null", "admin removed, settings restored")
    calls = [c for _, c in f.calls]
    i_admin = next(i for i, c in enumerate(calls) if "remove-active-admin" in c)
    i_unin = next(i for i, c in enumerate(calls) if "pm uninstall" in c)
    check(i_admin < i_unin, "admin removed before uninstall")
    ok, issues = phonestate.is_clean(f, before)
    check(ok and issues == [], f"clean again: {issues}")


def test_cleanup_warns_when_uninstall_fails():
    before = phonestate.snapshot(make_phone())
    f = make_phone(packages={"package:com.android.chrome", f"package:{PKG}"}, uninstall_ok=False)
    w = phonestate.cleanup(f, PKG, before, phonestate.snapshot(f))
    check(len(w) == 1 and PKG in w[0], f"warning names the package: {w}")


def test_cleanup_with_no_third_party_apps_before_still_removes_droppers():
    # a pristine phone has no third-party apps; the sample and anything it dropped must still go
    dropper = "com.example.dropped"
    f = make_phone(packages={f"package:{PKG}", f"package:{dropper}"})
    before = phonestate.snapshot(make_phone(packages=set()))
    w = phonestate.cleanup(f, PKG, before, phonestate.snapshot(f))
    unins = sorted(c for _, c in f.calls if "pm uninstall" in c)
    check(unins == sorted([f"pm uninstall '{PKG}'", f"pm uninstall '{dropper}'"]) and w == [],
          f"sample and dropper uninstalled, no skip warning: {unins} {w}")


def test_empty_package_list_is_unknown_not_empty():
    f = make_phone(packages=set())
    f.script.insert(0, ("shell", r"pm list packages", ""))          # the phone said nothing at all
    try:
        phonestate.snapshot(f)
        check(False, "an empty reply to both package lists must not become 'no apps'")
    except phonestate.Unknown:
        check(True, "unknown")
    ok, issues = phonestate.is_clean(f, {"packages": []})
    check(not ok and issues, f"is_clean fails closed on an empty reply: {issues}")
    g = make_phone(packages=set())         # -3 is empty but the full list answers: really no third-party apps
    check(phonestate.snapshot(g)["packages"] == [], "confirmed empty is empty")
    ok, issues = phonestate.is_clean(g, phonestate.snapshot(g))
    check(ok, f"a pristine phone is clean: {issues}")
    ok, _ = phonestate.is_clean(f, {"packages": ["package:x"]})
    check(not ok, "unknown is not clean against a non-empty baseline either")


def test_hostile_names_are_quoted_or_skipped():
    f = make_phone(packages={"package:com.android.chrome", "package:a';reboot;'"})
    before = {"packages": ["package:com.android.chrome"]}
    w = phonestate.cleanup(f, None, before, phonestate.snapshot(f))
    check(not any("reboot" in c for _, c in f.calls if "uninstall" in c) and w, f"odd package skipped: {w}")


def test_is_clean_reports_extra_package():
    f = make_phone(packages={"package:com.android.chrome", "package:evil.extra"})
    ok, issues = phonestate.is_clean(f, {"packages": ["package:com.android.chrome"]})
    check(not ok and any("evil.extra" in i for i in issues), f"dirty: {issues}")


def test_is_clean_fails_closed_when_phone_not_a_device():
    base = phonestate.snapshot(make_phone())
    ok, issues = phonestate.is_clean(make_phone(state="unknown"), base)
    check(not ok and issues, f"not clean when adb state is not device: {issues}")
    ok, _ = phonestate.is_clean(make_phone(state=""), base)
    check(not ok, "empty state fails closed")
    ok, _ = phonestate.is_clean(make_phone(), base)
    check(ok, "device state and matching snapshot is clean")


def test_quarantine_disables_instead_of_uninstalling():
    f = make_phone()
    w = phonestate.quarantine(f, PKG)
    cmds = [c for _, c in f.calls]
    check(any(c == f"am force-stop '{PKG}'" for c in cmds) and any(f"pm disable-user --user 0 '{PKG}'" in c for c in cmds),
          f"force-stop then disable-user: {cmds}")
    check(not any("uninstall" in c for c in cmds) and w == [], "no uninstall, no warnings")
    f = make_phone()
    w = phonestate.quarantine(f, "a';reboot;'")
    check(not f.calls and w, "hostile name: nothing run, warned")
    w = phonestate.quarantine(make_phone(), None)
    check(w, "unknown package warned")


def test_quarantine_reports_a_failed_disable():
    f = make_phone()
    f.script.insert(0, ("su", r"pm disable-user", "Exception: Unknown package\n"))
    w = phonestate.quarantine(f, PKG)
    check(len(w) == 1 and "disable" in w[0] and PKG in w[0], f"failure reported: {w}")
    f = make_phone()
    f.script.insert(0, ("su", r"pm disable-user", ""))
    check(phonestate.quarantine(f, PKG) != [], "empty reply is not success")


def test_baseline_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        check(phonestate.load_baseline(d) is None, "missing -> None")
        s = phonestate.snapshot(make_phone())
        p = phonestate.save_baseline(d, s)
        check(p.name == "baseline-state.json" and phonestate.load_baseline(d) == s, "roundtrip")
        p.write_text("{not json")
        try:
            phonestate.load_baseline(d)
            check(False, "corrupt accepted")
        except ValueError:
            check(True, "")


def main():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print(f"test_phonestate: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
