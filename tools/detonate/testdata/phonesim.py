"""A stateful scripted phone for the detonate tests: FakeAdb whose replies follow a small
state dict (packages, admins, settings, files), so snapshot/cleanup/run logic can be
exercised end to end. Synthetic only; nothing here talks to a real device."""
import io
import re
import tarfile

from fakeadb import FakeAdb

PKG = "com.example.sample"


def make_tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def make_phone(**over):
    st = {
        "packages": {"package:com.android.chrome"}, "admins": [], "a11y": "null", "notif": "null",
        "sms": "com.sms", "home": "com.launcher", "overlay": [],
        "install_adds": {f"package:{PKG}"}, "install_admin": None, "install_ok": True,
        "leftover": False, "alive": True, "stuck": False, "started": True,
        "files": {"run.jsonl": b'{"type":"x"}\n', "run.jsonl.marks": b"m\n", "console.log": b"stealthy: net\n"},
        "payloads": {"a.bin": b"payload"}, "tar_rc": 0, "state": "device", "pidfile": True, "grep_miss": 0, "uninstall_ok": True, "relaunch": False,
        "cat_rc": {}, "wc_reply": {},
    }
    st.update(over)

    def pl(prefix_re):
        return re.compile(prefix_re)

    def setter(key):
        def f(cmd):
            m = re.search(r"put secure \S+ (.+)$", cmd)
            st[key] = m.group(1).strip("'") if m else "null"
            return ""
        return f

    def install(cmd):
        if st["install_ok"]:
            st["packages"] |= st["install_adds"]
            if st["install_admin"]:
                st["admins"].append(st["install_admin"])
        return "Success\n" if st["install_ok"] else "Failure [INSTALL_FAILED]\n"

    def uninstall(cmd):
        m = re.search(r"pm uninstall '([^']*)'", cmd)
        if st["uninstall_ok"]:
            st["packages"].discard("package:" + m.group(1))
        return "Success\n" if st["uninstall_ok"] else "Failure\n"

    def rm_admin(cmd):
        m = re.search(r"remove-active-admin --user 0 '([^']*)'", cmd)
        st["admins"] = [a for a in st["admins"] if m.group(1) not in a]
        return "Success\nOK\n"

    def kill_int(cmd):
        if not st["stuck"]:
            st["alive"] = False
        return ""

    def alive(cmd):
        return "y\n" if st["alive"] and st["started"] else "n\n"

    def grep(cmd):
        if st["grep_miss"] > 0:
            st["grep_miss"] -= 1
            return "n\n"
        return "y\n" if st["started"] else "n\n"

    def tar_out(cmd, sink=None):
        return None

    def pull(cmd):
        # the work dir is root 0700 and adbd runs as shell: a plain adb pull of it can never succeed
        return False

    def cat_out(cmd):
        m = re.search(r"cat '/data/local/tmp/lab/([^']+)'", cmd.replace("'\\''", "'"))
        name = m.group(1) if m else ""
        if name in st["cat_rc"]:
            return (b"", st["cat_rc"][name])
        if name not in st["files"]:
            return (b"", 1)
        return (st["files"][name], 0)

    def wc(cmd):
        m = re.search(r"wc -c < '/data/local/tmp/lab/([^']+)'", cmd)
        name = m.group(1) if m else ""
        if name in st["wc_reply"]:
            return st["wc_reply"][name]
        if name not in st["files"]:
            return f"sh: can't open '{name}': No such file or directory\n"
        return f"{len(st['files'][name])}\n"

    script = [
        ("shell", r"pm list packages -3", lambda c: "".join(p + "\n" for p in sorted(st["packages"]))),
        ("shell", r"pm list packages$", lambda c: "package:android\n" + "".join(p + "\n" for p in sorted(st["packages"]))),
        ("shell", r"dumpsys device_policy", lambda c: "".join(f"  admin={a}\n" for a in st["admins"])),
        ("shell", r"settings get secure enabled_accessibility_services", lambda c: st["a11y"] + "\n"),
        ("shell", r"settings get secure enabled_notification_listeners", lambda c: st["notif"] + "\n"),
        ("shell", r"get-role-holders android\.app\.role\.SMS", lambda c: st["sms"] + "\n"),
        ("shell", r"get-role-holders android\.app\.role\.HOME", lambda c: st["home"] + "\n"),
        ("shell", r"appops query-op", lambda c: "".join(o + "\n" for o in st["overlay"])),
        ("shell", r"settings put secure enabled_accessibility_services", setter("a11y")),
        ("shell", r"settings delete secure enabled_accessibility_services", lambda c: st.update(a11y="null") or ""),
        ("shell", r"settings put secure enabled_notification_listeners", setter("notif")),
        ("shell", r"settings delete secure enabled_notification_listeners", lambda c: st.update(notif="null") or ""),
        ("shell", r"settings put secure accessibility_enabled", lambda c: ""),
        ("shell", r"pm uninstall", uninstall),
        ("state", r"", lambda c: st["state"]),
        ("shell", r"getprop ro.product.model", "Test Phone\n"),
        ("shell", r"getprop ro\.build\.version\.release", "16\n"),
        ("shell", r"am force-stop", ""),
        ("shell", r"resolve-activity", lambda c: "com.example.sample/.Main\n"),
        ("shell", r"am start", "Starting\n"),
        ("shell", r"pidof '", lambda c: "1234\n" if st["relaunch"] else ""),
        ("shell", r"appops set", ""),
        ("shell", r"pm grant", ""),
        ("shell", r"cmd notification allow_listener", ""),
        ("shell", r"dumpsys package", lambda c: (
            "Packages:\n  android.accessibilityservice.AccessibilityService:\n"
            f"      {PKG}/{PKG}.Svc filter 1\n"
            "  android.service.notification.NotificationListenerService:\n"
            f"      {PKG}/{PKG}.Nls filter 2\n"
            "    runtime permissions:\n      android.permission.READ_SMS: granted=false\n"
            "      android.permission.CAMERA: granted=false\n\n  other\n")),
        ("su", r"dpm remove-active-admin", rm_admin),
        ("su", r"pm disable-user", lambda c: "Package new state: disabled-user\n"),
        ("su", r"pm install", install),
        ("su", r"test -e .*run\.jsonl", lambda c: "y\n" if st["leftover"] else "n\n"),
        ("su", r"/proc/\$p/comm", lambda c: (kill_int(c) or "y\n") if st["pidfile"] and st.get("comm", "anubee") == "anubee" else "n\n"),
        ("su", r"test -s .*anubee\.pid", lambda c: "y\n" if st["pidfile"] else "n\n"),
        ("su", r"mkdir -p", ""),
        ("su", r"rm -f .*s\.apk", ""),
        ("su", r"grep -qs", grep),
        ("su", r"kill -0", alive),
        ("su", r"kill -INT", kill_int),
        ("su", r"pidof anubee", lambda c: "999\n" if st["alive"] and st["started"] else "none\n"),
        ("su", r"test -d .*payloads", lambda c: "y\n" if st["payloads"] else "n\n"),
        ("su", r"find .*payloads.* -type f", lambda c: f"{len(st['payloads'])}\n"),
        ("su", r"tail -n 5", "tail\n"),
        ("su", r"'/data/local/tmp/anubee' 'mod' 'mark'", ""),
        ("su", r"rm -rf", lambda c: st.update(files={}) or ""),
        ("exec_in", r"s\.apk", 0),
        ("exec_in", r"go\.sh", 0),
        ("su", r"setsid", ""),
        ("pull", r".", pull),
        ("exec_out", r"cat '", cat_out),
        ("su", r"wc -c <", wc),
        ("exec_out", r"tar", lambda c: (make_tar(st["payloads"]), st["tar_rc"])),
    ]
    fake = FakeAdb(script)
    fake.st = st
    return fake
