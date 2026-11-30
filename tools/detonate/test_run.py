#!/usr/bin/env python3
# Self-asserting tests for one detonation (FakeAdb phone sim, fake clock/tools; synthetic samples only).
# Run: python3 tools/detonate/test_run.py  (no pytest dependency)
import contextlib
import io
import os
import re
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "testdata"))
import signal  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from anubee_host import phonestate, run  # noqa: E402
from anubee_host.adb import AdbTimeout  # noqa: E402
from anubee_host.adb import sh_quote  # noqa: E402
from anubee_host.config import LabConfig  # noqa: E402
from phonesim import PKG, make_phone, make_tar  # noqa: E402
from test_sample import Tools, make_apk  # noqa: E402

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


class Clock:
    def __init__(self, on_sleep=None):
        self.t, self.sleeps, self.on_sleep = datetime(2026, 11, 29, 10, 0, 0), [], on_sleep

    def now(self):
        self.t += timedelta(seconds=1)
        return self.t

    def sleep(self, s):
        self.sleeps.append(s)
        if self.on_sleep:
            self.on_sleep(s)


class World:
    """tmp lab dir + config + a clean baseline + a synthetic sample."""
    def __init__(self, d, sample_name="s.apk", **phone_kw):
        self.d = Path(d)
        self.cfg = LabConfig(runs_dir=str(self.d / "runs"), profile_dir=str(self.d / "prof"),
                             keystore=str(self.d / "ks"), fakenet_log=str(self.d / "fn.jsonl"))
        (self.d / "prof").mkdir()
        self.fake_base = phonestate.snapshot(make_phone())
        phonestate.save_baseline(self.cfg.profile_dir, self.fake_base)
        self.sample = self.d / sample_name
        make_apk(self.sample)
        (self.d / "fn.jsonl").write_text('{"kind":"dns","name":"old"}\n')
        self.phone = make_phone(**phone_kw)
        self.opened = []
        self.tools = Tools()

    def go(self, clock=None, check_fn=lambda *a: 0, **kw):
        out, err = io.StringIO(), io.StringIO()
        kw.setdefault("minutes", 1)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                r = run.detonate(self.sample, self.cfg, self.phone, object(), clock=clock or Clock(),
                                 runner=self.tools, opener=self.opened.append, check=check_fn, **kw)
                return r, None, err.getvalue()
            except run.DetonateFailed as e:
                return None, e, err.getvalue()
            except Exception as e:  # noqa: BLE001
                return None, e, err.getvalue()

    def cmds(self, *methods):
        return [c for m, c in self.phone.calls if not methods or m in methods]

    def rundirs(self):
        p = Path(self.cfg.runs_dir)
        return sorted(p.iterdir()) if p.exists() else []


def marks_in(cmds):
    return [re.search(r"'mod' 'mark' '([^']*)'", c).group(1) for c in cmds if "'mod' 'mark'" in c]


def test_happy_path_and_phone_command_order():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        rd, err, _ = w.go()
        check(err is None and rd is not None, f"ok: {err}")
        calls = w.phone.calls
        text = [c for _, c in calls]
        def idx(rx, start=0):
            return next(i for i in range(start, len(text)) if re.search(rx, text[i]))
        order = [idx(r"pm install"), idx(r"go\.sh"), idx(r"am start"), idx(r"kill -INT"), idx(r"cat .*run\.jsonl'"),
                 idx(r"pm uninstall"), idx(r"rm -rf")]
        check(order == sorted(order), f"install < start < launch < stop < collect < uninstall < rm: {order}")
        check(idx(r"pm list packages", idx(r"rm -rf")) > idx(r"rm -rf"), "verify snapshot after the phone dir was removed")
        check(PKG not in w.phone.st["packages"] and w.phone.st["files"] == {}, "sample gone, work dir gone")
        check(rd.name.endswith("-unknown-" + w.sample_sha[:8]) if hasattr(w, "sample_sha") else rd.name.startswith("20261129-"),
              f"run dir name {rd.name}")
        check((rd.stat().st_mode & 0o777) == 0o700, "run dir is 0700")
        for f in ("run.jsonl", "run.jsonl.marks", "console.log", "meta.txt", "badging.txt", "before.txt", "after.txt",
                  "state-changes.diff", "fakenet.jsonl", "report.html", "payloads/a.bin"):
            check((rd / f).exists(), f"{f} exists")
        check((rd / "fakenet.jsonl").read_text() == "", "fakenet slice starts after the offset (nothing new)")
        meta = (rd / "meta.txt").read_text()
        check(f"package={PKG}" in meta and "device=Test Phone" in meta and "android=16" in meta and "stopped=" in meta
              and "aborted" not in meta and "infected" not in meta and "anubeelab" not in meta, f"meta: {meta}")
        check(w.opened == [rd / "report.html"], "report opened")
        check(not any("pm install" in c and " -r" in c for c in w.cmds()), "plain pm install, no -r")
        check((rd / "payloads" / "a.bin").stat().st_mode & 0o777 == 0o600, "payload file is 0600")
        check("<html" in (rd / "report.html").read_text().lower(), "report is html")


def test_marks_wrap_every_action():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.go()
        check(marks_in(w.cmds("su")) == ["launch", "grant-begin:overlay", "grant-end:overlay", "grant-begin:storage",
                                         "grant-end:storage", "grant-begin:runtime", "grant-end:runtime",
                                         "grant-begin:notif", "grant-end:notif", "grant-begin:a11y", "grant-end:a11y",
                                         "launch", "stop"], f"marks: {marks_in(w.cmds('su'))}")
        text = [c for _, c in w.phone.calls]
        for i, c in enumerate(text):
            if "am start" in c:
                check("'mod' 'mark' 'launch'" in text[i - 1], f"launch mark right before am start: {text[i-1]}")
            if "kill -INT" in c:
                check("'mod' 'mark' 'stop'" in c and c.index("'mod' 'mark' 'stop'") < c.index("kill -INT"),
                      "stop mark comes right before SIGINT in the same phone command")
        for k in ("overlay", "storage", "runtime", "notif", "a11y"):
            b = next(i for i, c in enumerate(text) if f"'grant-begin:{k}'" in c)
            e = next(i for i, c in enumerate(text) if f"'grant-end:{k}'" in c)
            check(e > b + 0 and (e - b >= 1), f"grant {k} wrapped")
        check(any("pm grant" in c and "READ_SMS" in c for c in text) and any("allow_listener" in c for c in text)
              and any("accessibility_enabled 1" in c for c in text), "grants executed")
        check(all("'--file' '/data/local/tmp/lab/run.jsonl.marks'" in c for c in text if "'mod' 'mark'" in c), "marks go to the marks file")


def test_no_grant_flag():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.go(grant=False)
        check(marks_in(w.cmds("su")) == ["launch", "stop"], f"marks: {marks_in(w.cmds('su'))}")


def test_collect_failure_keeps_phone_copy_and_quarantines():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, tar_rc=1)
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 6, f"exit 6: {err}")
        text = w.cmds()
        check(not any("rm -rf" in c for c in text), "no rm -rf on the phone")
        check(w.phone.st["files"] != {}, "phone copy kept")
        check(not any("uninstall" in c for c in text), "sample NOT uninstalled")
        i_stop = next(i for i, c in enumerate(text) if f"am force-stop '{PKG}'" in c and i > text.index(next(x for x in text if "kill -INT" in x)))
        i_dis = next(i for i, c in enumerate(text) if f"pm disable-user --user 0 '{PKG}'" in c)
        check(i_stop < i_dis, "force-stop then disable-user")
        check(f"package:{PKG}" in w.phone.st["packages"], "sample still on the phone, disabled")
        check((err.run_dir / "after.txt").exists() and (err.run_dir / "state-changes.diff").exists(), "after snapshot and diff still taken")
        meta = (err.run_dir / "meta.txt").read_text()
        check("aborted=collect" in meta and "dirty" not in meta, f"meta: {meta}")
        check(not (err.run_dir / "report.html").exists(), "no report from a partial collect")


def test_hostile_tar_member_rejected():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, payloads={"../evil.bin": b"x"})
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 6, f"hostile tar -> exit 6: {err}")
        check(not (Path(d) / "runs" / "evil.bin").exists() and not any(Path(d).rglob("evil.bin")), "nothing written outside")


def test_extract_tar_refuses_links():
    import tarfile
    with tempfile.TemporaryDirectory() as d:
        t = Path(d) / "x.tar"
        with tarfile.open(t, "w") as tf:
            ti = tarfile.TarInfo("l")
            ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
            tf.addfile(ti)
        try:
            run.extract_tar(t, Path(d) / "out")
            check(False, "symlink tar accepted")
        except ValueError:
            check(True, "")
        t.write_bytes(make_tar({"/abs": b"x"}))
        try:
            run.extract_tar(t, Path(d) / "out2")
            check(False, "absolute tar accepted")
        except ValueError:
            check(True, "")


def test_interrupt_runs_full_stop():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        fired = []

        def on_sleep(s):
            if s == 15 and not fired:       # the wait before the grants
                fired.append(1)
                raise KeyboardInterrupt
        rd, err, stderr = w.go(clock=Clock(on_sleep))
        check(isinstance(err, run.DetonateFailed) and err.code == 130, f"interrupted -> 130 after finalize: {err}")
        rd = err.run_dir
        text = w.cmds()
        check(marks_in(w.cmds("su")) == ["launch", "stop"], f"marks: {marks_in(w.cmds('su'))}")
        for rx in (r"kill -INT", r"cat .*run\.jsonl'", r"pm uninstall", r"rm -rf"):
            check(any(re.search(rx, c) for c in text), f"{rx} happened")
        check(text.index(next(c for c in text if "rm -rf" in c)) < len(text) - 1, "verify ran after rm")
        check("interrupted=yes" in (rd / "meta.txt").read_text() and (rd / "report.html").exists(), "meta + report")


def test_second_ctrl_c_during_cleanup_does_not_skip_verify():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        hits = []
        orig = next(r for m, rx, r in w.phone.script if m == "shell" and rx == r"pm uninstall")

        def flaky(cmd):
            if not hits:
                hits.append(1)
                raise KeyboardInterrupt
            return orig(cmd)
        w.phone.script.insert(0, ("shell", r"pm uninstall", flaky))
        rd, err, stderr = w.go()
        check(err is None, f"completes: {err}")
        check("finishing cleanup" in stderr, "tells the user it is finishing")
        check(PKG not in w.phone.st["packages"] and w.phone.st["files"] == {}, "cleanup completed anyway")
        text = w.cmds()
        i_rm = max(i for i, c in enumerate(text) if "rm -rf" in c)
        check(any("pm list packages" in c for c in text[i_rm:]), "verify still ran")


def test_hostile_sample_filename():
    with tempfile.TemporaryDirectory() as d:
        name = "a b';$(id).zip"
        w = World(d, sample_name=name)
        inner = Path(d) / "i.apk"
        make_apk(inner)
        with zipfile.ZipFile(w.sample, "w") as z:
            z.writestr("i.apk", inner.read_bytes())
        rd, err, _ = w.go()
        check(err is None, f"ok: {err}")
        for c in w.cmds():
            rest = c.replace(sh_quote(name), "")
            check("$(id)" not in rest and "a b'" not in rest, f"no filename fragment in: {c}")
        check("$(id)" not in rd.name and "$(id)" not in (rd / "meta.txt").read_text(), "filename not in run dir name or meta")


def test_hostile_package_name_from_aapt():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.tools = Tools(pkg="a';reboot;'")
        rd, err, _ = w.go()
        check(err is None and f"package={PKG}" in (rd / "meta.txt").read_text(), f"pkg derived from the install: {err}")
        check(not any("reboot" in c for c in w.cmds()), "hostile name never reaches the phone")


def test_refuses_dirty_phone():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, packages={"package:com.android.chrome", "package:evil.extra"})
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 4 and "detonate clean" in str(err), f"exit 4: {err}")
        check(not any("pm install" in c for c in w.cmds()) and not w.phone.calls_of("exec_in"), "no install call")
        check(w.rundirs() == [], "no run dir")


def test_refuses_without_baseline():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        os.unlink(Path(w.cfg.profile_dir) / "baseline-state.json")
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 4 and "anubee detonate setup first" in str(err), f"{err}")
        check(w.phone.calls == [], "no phone calls at all")


def test_preflight_failure_is_exit_3():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        rd, err, _ = w.go(check_fn=lambda *a: 1)
        check(isinstance(err, run.DetonateFailed) and err.code == 3 and w.phone.calls == [], f"{err}")


def test_leftover_run_on_phone_refused():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, leftover=True)
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 4 and not any("rm -rf" in c for c in w.cmds()), f"{err}")


def test_package_already_installed_refused():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.phone.st["packages"].add(f"package:{PKG}")
        phonestate.save_baseline(w.cfg.profile_dir, phonestate.snapshot(w.phone))
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 4 and not w.phone.calls_of("exec_in"), f"{err}")


def test_sample_refused_exit_2():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, sample_name="two.zip")
        with zipfile.ZipFile(w.sample, "w") as z:
            z.writestr("a.apk", b"1")
            z.writestr("b.apk", b"2")
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 2, f"{err}")
        check(not any("pm install" in c or "mkdir" in c for c in w.cmds()), "phone untouched")


def test_not_clean_after_cleanup_is_exit_5():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, uninstall_ok=False)
        rd, err, stderr = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 5, f"{err}")
        check("NOT CLEAN" in stderr and "aborted=dirty" in (err.run_dir / "meta.txt").read_text(), "loud + meta")
        check(w.phone.st["files"] == {}, "evidence was collected so the work dir is removed")


def test_install_failure_still_cleans_and_verifies():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, install_ok=False)
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 7 and err.run_dir, f"run error 7 with a run dir: {err}")
        check("aborted=install" in (err.run_dir / "meta.txt").read_text(), "meta names the phase")
        text = w.cmds()
        check(not any("kill -INT" in c for c in text) and any("rm -rf" in c for c in text), "no stop, but cleaned")
        check(sum("pm list packages" in c for c in text) >= 4, "verify ran")


def test_anubee_stuck_after_sigint_keeps_everything():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, stuck=True)
        rd, err, stderr = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 6, f"{err}")
        check(not any("rm -rf" in c for c in w.cmds()) and not any("cat '" in c and "run.jsonl'" in c for c in w.cmds()), "nothing pulled or deleted")
        check("still be running" in stderr, "says why")
        check(any(f"pm disable-user --user 0 '{PKG}'" in c for c in w.cmds()) and not any("uninstall" in c for c in w.cmds()),
              "disabled, not uninstalled")


def test_device_layer_named_in_report_profile():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        (Path(w.cfg.profile_dir) / "noise-device.json").write_text('{"version":1,"apps":["x"],"min_apps":1,"keys":{}}')
        captured = {}
        orig = run.profiles.merge_profiles

        def spy(*a, name):
            captured["name"] = name
            return orig(*a, name=name)
        run.profiles.merge_profiles = spy
        try:
            w.go()
        finally:
            run.profiles.merge_profiles = orig
        check(captured.get("name") == "base Android 16 + device layer", f"name {captured}")


def test_report_failure_not_fatal():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        orig = run._load_findings

        def boom():
            raise RuntimeError("no report for you")
        run._load_findings = boom
        try:
            rd, err, stderr = w.go()
        finally:
            run._load_findings = orig
        check(err is None and rd is not None and not (rd / "report.html").exists() and w.opened == [], f"{err}")
        check("report not built" in stderr and PKG not in w.phone.st["packages"], "warned; phone still cleaned")


def test_opener_failure_not_fatal():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)

        def bad(p):
            raise OSError("no explorer")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rd = run.detonate(w.sample, w.cfg, w.phone, object(), minutes=1, clock=Clock(), runner=w.tools,
                              opener=bad, check=lambda *a: 0)
        check((rd / "report.html").exists(), "opener failure ignored")


def _override(w, method, rx, reply):
    w.phone.script.insert(0, (method, rx, reply))


def test_tracer_did_not_start_still_runs_stop_path():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, started=False)
        rd, err, _ = w.go()
        text = w.cmds()
        check(isinstance(err, run.DetonateFailed) and err.code == 7, f"exit 7: {err}")
        check(any("kill -INT" in c for c in text) and any("pidof anubee" in c for c in text), "stop path ran")
        check("aborted=start" in (err.run_dir / "meta.txt").read_text(), "meta phase start")
        check(any("pm uninstall" in c for c in text) and PKG not in str(w.phone.st["packages"]), "uninstalled normally")


def test_ctrl_c_during_start_poll_with_live_tracer_deletes_nothing():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, grep_miss=50, stuck=True)
        fired = []

        def on_sleep(s):
            if s == 1 and not fired:
                fired.append(1)
                raise KeyboardInterrupt
        rd, err, stderr = w.go(clock=Clock(on_sleep))
        text = w.cmds()
        check(isinstance(err, run.DetonateFailed) and err.code == 6, f"stuck tracer -> 6: {err}")
        check(any("kill -INT" in c for c in text), "SIGINT sent although we never saw it start")
        check(not any("rm -rf" in c for c in text) and not any("uninstall" in c for c in text), "nothing deleted")
        check(any("disable-user" in c for c in text), "sample disabled")


def test_ctrl_c_during_start_poll_with_clean_stop_cleans_up():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, grep_miss=50)
        fired = []

        def on_sleep(s):
            if s == 1 and not fired:
                fired.append(1)
                raise KeyboardInterrupt
        rd, err, _ = w.go(clock=Clock(on_sleep))
        check(isinstance(err, run.DetonateFailed) and err.code == 130, f"130: {err}")
        check(any("kill -INT" in c for c in w.cmds()) and w.phone.st["files"] == {}, "stopped and cleaned")


def test_empty_replies_fail_closed():
    cases = [
        ("payload presence", r"test -d .*payloads", 6, True),
        ("payload count", r"find .*payloads", 6, True),
        ("payload count garbage", r"find .*payloads", 6, True),
        ("pidof anubee", r"pidof anubee", 6, True),
        ("leftover check", r"test -e .*run\.jsonl", 4, False),
    ]
    for name, rx, code, _ in cases:
        with tempfile.TemporaryDirectory() as d:
            w = World(d)
            _override(w, "su", rx, "" if "garbage" not in name else "lots\n")
            rd, err, _ = w.go()
            check(isinstance(err, run.DetonateFailed) and err.code == code, f"{name}: empty -> exit {code}: {err}")
            check(not any("rm -rf" in c for c in w.cmds()), f"{name}: no rm -rf")
            check(not any("uninstall" in c for c in w.cmds()) or code == 4, f"{name}: nothing uninstalled when evidence is unsure")


def test_empty_kill0_keeps_waiting():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        clock = Clock()
        seen = []
        _override(w, "su", r"kill -0 .*2>/dev/null", lambda c: "y\n" if not seen and not seen.append(1) else "")
        rd, err, _ = w.go(clock=clock)
        check(clock.sleeps.count(1) >= run.STOP_TRIES, f"empty kill -0 is not 'gone': {clock.sleeps.count(1)} waits")


def test_adb_state_not_device_blocks_rm_and_is_not_clean():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        calls = []

        def state(c):
            calls.append(1)
            return "device" if len(calls) <= 1 else "offline"   # the up-front check passes, later ones do not
        _override(w, "state", r"", state)
        rd, err, stderr = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 5, f"not device -> not clean -> 5: {err}")
        check(not any("rm -rf" in c for c in w.cmds()), "no rm -rf")


def test_generic_errors_become_exit_7_with_run_dir():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)

        def on_sleep(s):
            if s == 15:
                raise RuntimeError("boom")
        rd, err, _ = w.go(clock=Clock(on_sleep))
        check(isinstance(err, run.DetonateFailed) and err.code == 7 and err.run_dir, f"{err}")
        check("aborted=trace" in (err.run_dir / "meta.txt").read_text(), "phase trace")
        check(PKG not in w.phone.st["packages"] and w.phone.st["files"] == {}, "still cleaned")
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.tools = Tools()

        def bad(argv, **kw):
            if argv[:2] == ["apksigner", "verify"]:
                raise ValueError("odd")
            return Tools()(argv, **kw)
        w.tools = bad
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 7 and err.run_dir is None, f"pre-run error wrapped: {err}")


def test_precedence_6_over_5_over_7_over_130():
    def boom(s):
        if s == 15:
            raise RuntimeError("boom")

    def ctrlc(s):
        if s == 15:
            raise KeyboardInterrupt
    for kw, clk, want in ((dict(tar_rc=1, uninstall_ok=False), boom, 6), (dict(tar_rc=1), ctrlc, 6),
                          (dict(uninstall_ok=False), boom, 5), ({}, boom, 7), ({}, ctrlc, 130)):
        with tempfile.TemporaryDirectory() as d:
            w = World(d, **kw)
            rd, err, _ = w.go(clock=Clock(clk))
            check(isinstance(err, run.DetonateFailed) and err.code == want, f"{kw} {clk.__name__}: want {want}, got {err}")


def test_timeout_in_a_step_is_a_failed_step_not_a_crash():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)

        def hang(c):
            raise AdbTimeout("adb pull timed out")
        _override(w, "exec_out", r"cat ", hang)
        rd, err, stderr = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 6, f"pull timeout -> collect failed: {err}")
        check(any("disable-user" in c for c in w.cmds()) and not any("rm -rf" in c for c in w.cmds()), "quarantined, nothing deleted")
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        _override(w, "su", r"kill -INT", hang)
        rd, err, _ = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 6 and not any("rm -rf" in c for c in w.cmds()),
              f"stop timeout -> treated as stuck: {err}")


def test_package_mismatch_uses_installed_and_warns():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        w.tools = Tools(pkg="com.other.name")
        rd, err, _ = w.go()
        meta = (rd / "meta.txt").read_text()
        check(err is None and f"package={PKG}" in meta and "warn=" in meta and "com.other.name" in meta, f"{err} {meta}")


def test_meta_write_failure_in_finalize_does_not_skip_cleanup():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        orig = run._Meta.set

        def flaky(self, k, v):
            if k == "stopped":
                raise OSError("disk full")
            return orig(self, k, v)
        run._Meta.set = flaky
        try:
            rd, err, stderr = w.go()
        finally:
            run._Meta.set = orig
        check(err is None and PKG not in w.phone.st["packages"] and w.phone.st["files"] == {}, f"cleaned anyway: {err}")


def test_signals_are_ignored_during_finalize_and_handlers_restored():
    before = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        hits = []
        orig = next(r for m, rx, r in w.phone.script if m == "shell" and rx == r"pm uninstall")

        def signalled(cmd):
            hits.append(cmd)
            if len(hits) == 1:
                signal.raise_signal(signal.SIGINT)      # a real Ctrl-C in the middle of cleanup
            return orig(cmd)
        _override(w, "shell", r"pm uninstall", signalled)
        rd, err, stderr = w.go()
        check(err is None and len(hits) == 1 and "finishing cleanup" not in stderr, f"signal ignored, step not re-run: {err} {len(hits)}")
        check(PKG not in w.phone.st["packages"], "uninstall happened")
    check({s: signal.getsignal(s) for s in before} == before, "handlers restored after the run")


def test_sigterm_in_body_is_a_clean_interrupt():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)

        def on_sleep(s):
            if s == 15:
                signal.raise_signal(signal.SIGTERM)
        rd, err, _ = w.go(clock=Clock(on_sleep))
        check(isinstance(err, run.DetonateFailed) and err.code == 130, f"SIGTERM handled like Ctrl-C: {err}")
        check(any("kill -INT" in c for c in w.cmds()) and w.phone.st["files"] == {}, "stopped and cleaned")


def test_second_signal_cannot_escape_the_handler():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        res = []

        def on_sleep(s):
            if s == 15 and not res:
                h = signal.getsignal(signal.SIGINT)
                try:
                    h(signal.SIGINT, None)
                except KeyboardInterrupt:
                    res.append("first raised")
                try:
                    h(signal.SIGTERM, None)
                    res.append("second returned")
                except KeyboardInterrupt:
                    res.append("second raised")
                raise KeyboardInterrupt
        rd, err, _ = w.go(clock=Clock(on_sleep))
        check(res == ["first raised", "second returned"], f"second signal swallowed: {res}")
        check(isinstance(err, run.DetonateFailed) and err.code == 130, f"{err}")


def _late_start(w, hold):
    """The detached start's adb call is slow: it returns (and the tracer comes alive) only later."""
    gate = threading.Event()

    def slow(cmd):
        gate.wait(hold)
        w.phone.st["started"] = True
        w.phone.st["alive"] = True
        return ""
    _override(w, "su", r"setsid", slow)
    return gate


def test_finalize_joins_the_start_thread_before_stopping():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, grep_miss=50, started=False)
        _late_start(w, 0.4)
        saved = run.START_JOIN
        run.START_JOIN = 0.05
        fired = []

        def on_sleep(s):
            if s == 1 and not fired:
                fired.append(1)
                raise KeyboardInterrupt
        try:
            rd, err, _ = w.go(clock=Clock(on_sleep))
        finally:
            run.START_JOIN = saved
        time.sleep(0.7)                  # a start that was never joined would land about now
        check(isinstance(err, run.DetonateFailed) and err.code == 130, f"{err}")
        check(w.phone.st["alive"] is False, "the late tracer was stopped, not left running")


def test_late_tracer_after_rm_is_stopped_and_exits_5():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, grep_miss=50, started=False)
        gate = _late_start(w, 5)
        orig = next(r for m, rx, r in w.phone.script if m == "su" and rx == r"rm -rf")

        def rm(cmd):
            r = orig(cmd)
            gate.set()
            time.sleep(0.3)             # the late start lands right after the delete
            return r
        _override(w, "su", r"rm -rf", rm)
        saved = (run.START_JOIN, run.JOIN_TIMEOUT)
        run.START_JOIN, run.JOIN_TIMEOUT = 0.05, 0.05
        fired = []

        def on_sleep(s):
            if s == 1 and not fired:
                fired.append(1)
                raise KeyboardInterrupt
        try:
            rd, err, _ = w.go(clock=Clock(on_sleep))
        finally:
            run.START_JOIN, run.JOIN_TIMEOUT = saved
        check(isinstance(err, run.DetonateFailed) and err.code == 5, f"late tracer -> 5: {err}")
        check("late-tracer" in (err.run_dir / "meta.txt").read_text(), "meta warn=late-tracer")
        check(w.phone.st["alive"] is False, "late tracer SIGINTed")


def test_failed_late_tracer_recheck_exits_5():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        orig = next(r for m, rx, r in w.phone.script if m == "su" and rx == r"rm -rf")
        gone = []

        def rm(cmd):
            gone.append(1)
            return orig(cmd)

        def pidof(cmd):
            if gone:
                raise AdbTimeout("adb shell timed out")
            return "none\n"
        _override(w, "su", r"pidof anubee", pidof)
        _override(w, "su", r"rm -rf", rm)
        rd, err, stderr = w.go()
        check(isinstance(err, run.DetonateFailed) and err.code == 5, f"unverifiable late-tracer re-check -> 5: {err}")
        check("late-tracer" in (err.run_dir / "meta.txt").read_text(), "meta warn=late-tracer")


def test_android_release_mismatch_is_warned():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        _override(w, "shell", r"getprop ro\.build\.version\.release", "14\n")
        rd, err, stderr = w.go()
        meta = (rd / "meta.txt").read_text()
        check(err is None and "warn=" in meta and "Android 14" in meta and "Android 16" in meta, f"meta warn: {meta}")
        check("Android 14" in stderr, f"stderr line: {stderr!r}")
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        rd, err, stderr = w.go()
        check("warn=" not in (rd / "meta.txt").read_text() and "base noise profile" not in stderr, "matching release: no warning")


def test_start_thread_error_is_recorded_not_a_traceback():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)

        def hang(c):
            raise AdbTimeout("adb shell timed out")
        _override(w, "su", r"setsid", hang)
        hooked = []
        old_hook = threading.excepthook
        threading.excepthook = lambda a: hooked.append(a)
        try:
            rd, err, _ = w.go()
        finally:
            threading.excepthook = old_hook
        check(hooked == [], f"no unhandled thread exception: {hooked}")
        rdir = rd or (err.run_dir if isinstance(err, run.DetonateFailed) else None)
        meta = (rdir / "meta.txt").read_text() if rdir else ""
        check("warn=" in meta and "start" in meta and "timed out" in meta, f"recorded in meta: {meta}")


def test_cleanup_falls_back_to_aapt_package_when_snapshots_fail():
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        orig = next(r for m, rx, r in w.phone.script if m == "shell" and rx == r"pm list packages -3")
        n = []

        def flaky(cmd):
            n.append(1)
            if len(n) >= 3:                   # after the up-front is_clean and the before snapshot
                raise AdbTimeout("adb shell timed out")
            return orig(cmd)
        _override(w, "shell", r"pm list packages -3", flaky)
        rd, err, _ = w.go()
        check(any(f"pm uninstall '{PKG}'" in c for c in w.cmds()), f"sample uninstalled from prep.pkg: {err}")
        check(isinstance(err, run.DetonateFailed) and err.code in (5, 7), f"{err}")


def test_failed_quarantine_is_flagged_and_still_exit_6():
    with tempfile.TemporaryDirectory() as d:
        w = World(d, tar_rc=1)
        _override(w, "su", r"pm disable-user", "Exception\n")
        rd, err, _ = w.go()
        meta = (err.run_dir / "meta.txt").read_text()
        check(isinstance(err, run.DetonateFailed) and err.code == 6 and "quarantine-failed" in meta, f"{err} {meta}")


def test_evidence_comes_through_su_cat_never_adb_pull():
    # the work dir is root 0700; adbd (shell) cannot pull from it
    with tempfile.TemporaryDirectory() as d:
        w = World(d)
        rd, err, _ = w.go()
        check(err is None, f"ok: {err}")
        check(w.cmds("pull") == [], f"no adb pull at all: {w.cmds('pull')}")
        check((rd / "run.jsonl").read_bytes() == b'{"type":"x"}\n', "run.jsonl arrived through su cat")
        check((rd / "console.log").read_bytes() == b"stealthy: net\n", "console.log arrived")
        check((rd / "run.jsonl").stat().st_mode & 0o777 == 0o600, "evidence file is 0600")
        check(any(m == "exec_out" and "su -c" in c and "cat " in c for m, c in w.phone.calls), "su -c cat via exec_out")


def test_fetch_checks_exit_status_and_size():
    cases = (("cat fails on run.jsonl", dict(cat_rc={"run.jsonl": 1}), 6),
             ("size short of the phone's wc", dict(wc_reply={"run.jsonl.marks": "9999\n"}), 6),
             ("unclear wc reply", dict(wc_reply={"run.jsonl": "garbage\n"}), 6),
             ("empty wc reply", dict(wc_reply={"run.jsonl": ""}), 6))
    for label, kw, want in cases:
        with tempfile.TemporaryDirectory() as d:
            w = World(d, **kw)
            rd, err, stderr = w.go()
            check(isinstance(err, run.DetonateFailed) and err.code == want, f"{label}: want {want}, got {err}")
            check(not any("rm -rf" in c for c in w.cmds()) and w.phone.st["files"] != {}, f"{label}: phone copy kept")
            if isinstance(err, run.DetonateFailed):
                bad = [n for n in ("run.jsonl", "run.jsonl.marks") if (err.run_dir / n).exists()
                       and (err.run_dir / n).read_bytes() != w.phone.st["files"][n]]
                check(not bad, f"{label}: no truncated evidence left behind: {bad}")
    with tempfile.TemporaryDirectory() as d:     # console.log is optional: its failure is not fatal
        w = World(d, cat_rc={"console.log": 1})
        rd, err, _ = w.go()
        check(err is None and not (rd / "console.log").exists(), f"console.log optional: {err}")


def main():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print(f"test_run: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
