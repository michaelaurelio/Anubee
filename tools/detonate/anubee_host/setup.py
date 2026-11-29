"""setup, relearn, clean and report: the lab's one-time install, noise learning and recovery.
Setup is the only place that joins the phone to the lab Wi-Fi and installs the network jail.
Every phone action goes through Adb; every host action through an injectable seam."""
import getpass as getpass_mod
import io
import ipaddress
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from . import config, phonestate, profiles
from .adb import phone_cmd, sh_quote
from .preflight import check_main
from .run import PKG_RE, SystemClock, _load_findings, extract_tar

HERE = Path(__file__).resolve().parent
PHONE_DIR = HERE.parent / "phone"
DEFAULT_ANUBEE_BIN = HERE.parents[1] / "build" / "anubee"
LAB_DIR = "/data/adb/anubee-lab"
HOOK_PATH = "/data/adb/service.d/anubee-lab-net.sh"
POLICY_XML = "/data/system/device_policies.xml"
INSTALL_HINT = {"adb": "adb", "aapt": "aapt", "apksigner": "apksigner", "zipalign": "zipalign",
                "7z": "p7zip-full", "python3": "python3"}
# Generic root/hook manager tool names (no vendor names); matched against `pm list packages`.
GIVEAWAY_RE = re.compile(r"magisk|kitsune|supersu|kernelsu|ksu|apatch|lsposed|edxposed|xposed|zygisk|shamiko|riru|"
                         r"hidemyapplist|frida", re.I)
RELEARN_SKIP_RE = re.compile(r"settings|dialer|contacts|messag|phone|launcher|telecom|\.sms|\.mms", re.I)
RELEARN_APPS = 4
RELEARN_SECONDS = 90
START_TRIES = 30
STOP_TRIES = 60
START_JOIN = 2
BOOT_TRIES = 90
_IF_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_ACT_RE = re.compile(r"^[A-Za-z0-9_.$]+/[A-Za-z0-9_.$]+$")
EXIT_COLLECT = 6


def _yes(ans, strict=False):
    a = (ans or "").strip().lower()
    return a == "yes" if strict else a.startswith("y")


def _say(m):
    print(f"[setup] {m}", flush=True)


def _jail_on(adb) -> bool:
    adb.su(f"rm -f {LAB_DIR}/off")
    out = adb.su(f"sh {LAB_DIR}/lab-net.sh on >/dev/null 2>&1 && sh {LAB_DIR}/lab-net.sh check "
                 "&& echo JAIL_OK || echo JAIL_FAIL")
    return out.strip() == "JAIL_OK"


def _push(adb, data: bytes, dest, mode="644"):
    rc = adb.exec_in("su -c " + sh_quote(f"cat > {sh_quote(dest)} && chmod {mode} {sh_quote(dest)}"),
                     io.BytesIO(data))
    if rc != 0:
        raise RuntimeError(f"could not write {dest} on the phone: {getattr(adb, 'last_error', '')}")


def _join_wifi(adb, ssid, cred):
    """The credential travels only as exec_in data into a 0600 file; a tiny phone-side snippet reads it
    into `cmd wifi connect-network`. Its argv inside that snippet is the one brief exposure."""
    f = f"{LAB_DIR}/hotspot.cred"
    try:
        rc = adb.exec_in("su -c " + sh_quote(f"umask 077; cat > {sh_quote(f)}"), io.BytesIO(cred.encode()))
        if rc != 0:
            raise RuntimeError("could not stage the hotspot credential on the phone")
        adb.su("cmd wifi set-wifi-enabled enabled")
        adb.su(f'cmd wifi connect-network {sh_quote(ssid)} wpa2 "$(cat {sh_quote(f)})"')
    finally:
        adb.su(f"rm -f {sh_quote(f)}")


def _parse_cred(text):
    m = re.search(r"^\s*(?:password|passphrase|key)\s*[:=]\s*(\S.*?)\s*$", text or "", re.I | re.M)
    return m.group(1) if m else None


def setup_main(cfg, adb, host, ask=input, *, getpass=getpass_mod.getpass, which=shutil.which, check=check_main,
               sleep=time.sleep, cfg_path=config.DEFAULT_PATH, anubee_bin=None, phone_dir=None, relearn=None) -> int:
    pdir = Path(phone_dir) if phone_dir else PHONE_DIR
    binary = Path(anubee_bin) if anubee_bin else DEFAULT_ANUBEE_BIN
    # 1. host tools
    missing = [t for t in INSTALL_HINT if not which(t)]
    if missing:
        print("setup: missing tools: " + ", ".join(missing) + "; install: " +
              " ".join(INSTALL_HINT[t] for t in missing), file=sys.stderr)
        return 1
    # 2. lab network settings
    ssid = ask(f"hotspot SSID [{cfg.ssid}]: ").strip() or cfg.ssid
    mode = ask(f"hotspot mode (windows/router) [{cfg.hotspot_mode}]: ").strip().lower() or cfg.hotspot_mode
    if not ssid or "\n" in ssid or "\0" in ssid:
        print("setup: an SSID is required", file=sys.stderr)
        return 1
    if mode not in ("windows", "router"):
        print("setup: hotspot mode must be windows or router", file=sys.stderr)
        return 1
    try:
        ipaddress.ip_address(cfg.lab_ip)
    except ValueError:
        print(f"setup: lab_ip {cfg.lab_ip!r} is not an IP address", file=sys.stderr)
        return 1
    if not _IF_RE.match(cfg.wifi_if):
        print(f"setup: wifi_if {cfg.wifi_if!r} is not an interface name", file=sys.stderr)
        return 1
    cfg.ssid, cfg.hotspot_mode = ssid, mode
    config.save(cfg, cfg_path)
    try:
        # 3. anubee
        _push(adb, binary.read_bytes(), cfg.anubee_path, "755")
        # 4. jail scripts, lab.conf, boot hook
        _push(adb, (pdir / "lab-net.sh").read_bytes(), f"{LAB_DIR}/lab-net.sh", "755")
        boot = (pdir / "lab-net-boot.sh").read_bytes()
        _push(adb, boot, f"{LAB_DIR}/lab-net-boot.sh", "755")
        _push(adb, f"LAB={cfg.lab_ip}\nIF={cfg.wifi_if}\n".encode(), f"{LAB_DIR}/lab.conf", "600")
        adb.su("mkdir -p /data/adb/service.d")
        _push(adb, boot, HOOK_PATH, "755")
    except (OSError, RuntimeError) as e:
        print(f"setup: {e}", file=sys.stderr)
        return 1
    # 5. clear the off flag, jail on (fails closed: no join without a verified jail)
    if not _jail_on(adb):
        print("setup: the network jail did not come up (lab-net.sh on/check failed); not joining Wi-Fi",
              file=sys.stderr)
        return 1
    _say("network jail installed and on")
    # 6. no join onto a phone that may hold a sample: verify or take the baseline first
    try:
        baseline = phonestate.load_baseline(cfg.profile_dir)
    except ValueError as e:
        print(f"setup: {e}", file=sys.stderr)
        return 1
    if baseline is None:
        if not _yes(ask("This is the first setup. Type 'yes' to confirm no sample has been installed on this phone: "),
                    strict=True):
            print("setup: not confirmed; nothing joined, no baseline taken", file=sys.stderr)
            return 1
        phonestate.save_baseline(cfg.profile_dir, phonestate.snapshot(adb))
        _say("baseline of the clean phone stored")
    else:
        clean, issues = phonestate.is_clean(adb, baseline)
        if not clean:
            print("setup: the phone differs from the stored baseline (" + "; ".join(issues) +
                  "); not joining Wi-Fi. Run anubee clean first.", file=sys.stderr)
            return 1
    # 7. hotspot, credential, join
    out = host.start_hotspot()
    cred = config.read_secret("hotspot", cfg.profile_dir) or _parse_cred(out if isinstance(out, str) else "")
    if not cred:
        cred = getpass("hotspot password (not shown): ")
    if not cred:
        print("setup: no hotspot password given", file=sys.stderr)
        return 1
    config.store_secret("hotspot", cred, cfg.profile_dir)
    try:
        _join_wifi(adb, ssid, cred)
    except Exception as e:  # noqa: BLE001
        print(f"setup: could not join the lab Wi-Fi: {type(e).__name__}", file=sys.stderr)
        return 1
    sleep(8)
    # 8. check
    if check(adb, cfg, host) != 0:
        print("setup: the lab check failed after the join", file=sys.stderr)
        return 1
    # 9. root-hiding giveaways: once
    names = [l[8:] for l in adb.su("pm list packages").splitlines() if l.startswith("package:")]
    hits = sorted(n for n in names if GIVEAWAY_RE.search(n))
    if hits:
        print("[setup] root/hook tools a sample could look for are installed on this phone (giveaways):")
        for h in hits:
            print(f"  {h}")
        if not _yes(ask("Continue with these installed? [y/N] ")):
            print("setup: stopped by you; the jail and baseline are in place", file=sys.stderr)
            return 1
    # 10. optional secrets
    if _yes(ask("Set a keystore password for re-signing samples? [y/N] ")):
        pw = getpass("keystore password (not shown): ")
        if pw:
            config.store_secret("keystore", pw, cfg.profile_dir)
    if _yes(ask("Store a MalwareBazaar key? [y/N] ")):
        key = getpass("MalwareBazaar key (not shown): ")
        if key:
            config.store_secret("malwarebazaar", key, cfg.profile_dir)
    # 11. relearn
    if _yes(ask("Run relearn now (trace a few preinstalled apps for the device noise layer)? [y/N] ")):
        return (relearn or relearn_main)(cfg, adb, host, None)
    _say("setup done; run anubee check, then anubee detonate")
    return 0


# ---- collecting a run off the phone ---------------------------------------------------------

def _collect(adb, cfg, run_dir: Path, tmp: Path, warnings: list) -> bool:
    """Pull run.jsonl, marks, console.log and the payload tar into run_dir. True only if all arrived."""
    q, dev = sh_quote, cfg.dev_dir
    run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(run_dir, 0o700)
    ok = True
    for name in ("run.jsonl", "run.jsonl.marks", "console.log"):
        have = "y" if name == "console.log" else adb.su(f"test -e {q(dev + '/' + name)} && echo y || echo n").strip()
        if have == "n":
            continue
        if have != "y":
            warnings.append(f"could not tell whether {name} exists")
            ok = False
            continue
        if not adb.pull(f"{dev}/{name}", run_dir / name) and name != "console.log":
            warnings.append(f"could not pull {name}")
            ok = False
    pdir = f"{dev}/run.jsonl.payloads"
    present = adb.su(f"test -d {q(pdir)} && echo y || echo n").strip()
    if present == "y":
        spool = tmp / "payloads.tar"
        with open(spool, "wb") as sink:
            rc = adb.exec_out("su -c " + q(f"tar -C {q(pdir)} -cf - ."), sink)
        if rc != 0:
            warnings.append(f"payload tar stream failed (status {rc})")
            return False
        try:
            n = extract_tar(spool, run_dir / "payloads")
        except (tarfile.TarError, ValueError, OSError) as e:
            warnings.append(f"payload tar rejected: {e}")
            return False
        want = adb.su(f"find {q(pdir)} -type f | wc -l").strip()
        if not want.isdigit() or int(want) != n:
            warnings.append(f"payloads: {want!r} on the phone, {n} arrived")
            ok = False
    elif present != "n":
        warnings.append(f"could not tell whether payloads exist: {present!r}")
        return False
    return ok


# ---- relearn --------------------------------------------------------------------------------

def _launcher_apps(adb) -> list:
    out = []
    names = sorted(l[8:].strip() for l in adb.shell("pm list packages -s").splitlines() if l.startswith("package:"))
    for p in names:
        if not PKG_RE.match(p) or RELEARN_SKIP_RE.search(p):
            continue
        act = adb.shell("cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "
                        f"{sh_quote(p)} | tail -1").strip().splitlines()
        if act and _ACT_RE.match(act[-1].strip()):
            out.append(p)
    return out


def _trace_app(adb, cfg, pkg, run_dir: Path, tmp: Path, clock, warnings) -> bool:
    """Trace one preinstalled app for RELEARN_SECONDS with no grants. The tracer is always stopped;
    the work dir is removed only after a complete collect."""
    q, dev = sh_quote, cfg.dev_dir
    pidfile = q(dev + "/anubee.pid")
    marks = f"{dev}/run.jsonl.marks"
    launched = started = False
    th = None
    try:
        adb.su(f"mkdir -p {q(dev)} && chmod 700 {q(dev)}")
        go = (f"#!/system/bin/sh\necho $$ > {pidfile}\n"
              f"exec {q(cfg.anubee_path)} mod triage -P {q(pkg)} --no-launch -o {q(dev + '/run.jsonl')}"
              f" > {q(dev + '/console.log')} 2>&1 < /dev/null\n").encode()
        if adb.exec_in("su -c " + q(f"cat > {q(dev + '/go.sh')}"), io.BytesIO(go)) != 0:
            raise RuntimeError("could not write go.sh on the phone")
        launched = True
        th = threading.Thread(target=lambda: adb.su(
            f"cd {q(dev)} && setsid sh {q(dev + '/go.sh')} > /dev/null 2>&1 < /dev/null &"), daemon=True)
        th.start()
        th.join(START_JOIN)
        for _ in range(START_TRIES):
            if adb.su(f"grep -qs 'stealthy: net' {q(dev + '/console.log')} && echo y || echo n").strip() == "y":
                break
            clock.sleep(1)
        if adb.su(f"kill -0 $(cat {pidfile}) 2>/dev/null && echo y || echo n").strip() != "y":
            raise RuntimeError("anubee did not start on the phone")
        started = True
        clock.sleep(2)
        act = adb.shell("cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "
                        f"{q(pkg)} | tail -1").strip().splitlines()
        adb.su(phone_cmd(["mark", "launch", "--file", marks], anubee=cfg.anubee_path))
        adb.shell(f"am start -n {q(act[-1].strip())}")
        clock.sleep(RELEARN_SECONDS)
    except Exception as e:  # noqa: BLE001
        warnings.append(f"{type(e).__name__}: {e}")
        return_ok = False
    else:
        return_ok = True
    finally:
        if launched:
            if started:
                adb.su(phone_cmd(["mark", "stop", "--file", marks], anubee=cfg.anubee_path))
            adb.su(f"kill -INT $(cat {pidfile})")
            for _ in range(STOP_TRIES):
                if adb.su(f"kill -0 $(cat {pidfile}) 2>/dev/null && echo y || echo n").strip() == "n":
                    break
                clock.sleep(1)
        adb.shell(f"am force-stop {q(pkg)}")
    if not return_ok or not started:
        return False
    if adb.su("pidof anubee || echo none").strip() != "none":
        warnings.append("anubee may still be running: nothing collected or deleted")
        return False
    if not _collect(adb, cfg, run_dir, tmp, warnings):
        return False
    adb.su(f"rm -rf {q(dev)}")
    return True


def relearn_main(cfg, adb, host, apps=None, *, clock=None, check=check_main) -> int:
    clock = clock or SystemClock()
    if apps:
        bad = [a for a in apps if not PKG_RE.match(a)]
        if bad:
            print("relearn: not a package name: " + ", ".join(repr(b) for b in bad), file=sys.stderr)
            return 2
    if check(adb, cfg, host) != 0:
        print("relearn: preflight failed: the lab is not isolated", file=sys.stderr)
        return 3
    try:
        baseline = phonestate.load_baseline(cfg.profile_dir)
    except ValueError as e:
        print(f"relearn: {e}", file=sys.stderr)
        return 4
    if baseline is None:
        print("relearn: no clean-phone baseline: run anubee setup first", file=sys.stderr)
        return 4
    clean, issues = phonestate.is_clean(adb, baseline)
    if not clean:
        print("relearn: the phone is not clean (" + "; ".join(issues) + "): run anubee clean", file=sys.stderr)
        return 4
    left = adb.su(f"test -e {sh_quote(cfg.dev_dir + '/run.jsonl')} && echo y || echo n").strip()
    if left != "n":
        print(f"relearn: {cfg.dev_dir} on the phone holds an earlier run or could not be checked: run anubee clean",
              file=sys.stderr)
        return 4
    picks = list(apps) if apps else _launcher_apps(adb)[:RELEARN_APPS]
    if not picks:
        print("relearn: no preinstalled launcher apps found", file=sys.stderr)
        return 1
    fm = _load_findings()
    runs = []
    with tempfile.TemporaryDirectory(prefix="anubee-relearn-") as td:
        for pkg in picks:
            name = re.sub(r"[^a-z0-9-]+", "-", pkg.rsplit(".", 1)[-1].lower()).strip("-") or "app"
            run_dir = Path(cfg.runs_dir) / f"{clock.now():%Y%m%d-%H%M%S}-baseline-{name}"
            warns = []
            _say(f"tracing {pkg} for {RELEARN_SECONDS} s")
            ok = _trace_app(adb, cfg, pkg, run_dir, Path(td), clock, warns)
            for w in warns:
                print(f"[relearn] warning: {w}", file=sys.stderr)
            if not ok:
                print(f"relearn: tracing {pkg} failed; stopping (run dir {run_dir})", file=sys.stderr)
                return 1
            runs.append((str(run_dir / "run.jsonl"), pkg))
    prof = fm.build_profile(runs)
    out = Path(os.path.expanduser(str(cfg.profile_dir))) / "noise-device.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(prof, indent=1, sort_keys=True) + "\n")
    os.replace(tmp, out)
    _say(f"device noise layer written from {len(runs)} app(s): {out}")
    clean, issues = phonestate.is_clean(adb, baseline)
    if not clean:
        print("relearn: warning: the phone differs from the baseline now: " + "; ".join(issues), file=sys.stderr)
        return 5
    return 0


# ---- clean ----------------------------------------------------------------------------------

def _stop_tracer(adb, clock):
    if adb.su("pidof anubee || echo none").strip() == "none":
        return
    adb.su("kill -INT $(pidof anubee)")
    for _ in range(30):
        if adb.su("pidof anubee || echo none").strip() == "none":
            return
        clock.sleep(1)
    adb.su("kill -9 $(pidof anubee)")


def _admin_policy_edit(xml: str, comp: str):
    """(new_xml, None) with only the <admin name=comp> element removed, or (None, why) when unsure."""
    try:
        before = [a.get("name") for a in ET.fromstring(xml).iter("admin")]
    except ET.ParseError as e:
        return None, f"the policy file is not readable text XML ({e})"
    hits = [m for m in re.finditer(r'[ \t]*<admin name="([^"]*)"[^>]*?(?<!/)>.*?</admin>[ \t]*\n?', xml, re.S)
            if m.group(1) == comp]
    if len(hits) != 1 or before.count(comp) != 1:
        return None, f"expected exactly one admin entry for {comp}, found {before.count(comp)}"
    new = xml[:hits[0].start()] + xml[hits[0].end():]
    try:
        after = [a.get("name") for a in ET.fromstring(new).iter("admin")]
    except ET.ParseError as e:
        return None, f"the edited policy would not parse ({e})"
    if after != [b for b in before if b != comp] or before.count(comp) != 1:
        return None, "the edit would change more than the one admin entry"
    return new, None


def remove_admin_root(adb, comp, say=_say) -> str | None:
    """Root route for an admin dpm will not remove: disable its package, edit its entry out of the policy
    file (backup first). Returns None when edited, else the reason it was left alone. Needs a reboot."""
    q = sh_quote
    if not phonestate._COMP_RE.match(comp):
        return f"device admin with an odd name left alone: {comp!r}"
    pkg = comp.split("/")[0]
    if "OK" in adb.su(f"dpm remove-active-admin --user 0 {q(comp)} && echo OK"):
        return None
    adb.su(f"pm disable-user --user 0 {q(pkg)}")
    xml = adb.su(f"cat {POLICY_XML}")
    new, why = _admin_policy_edit(xml, comp)
    if new is None:
        return f"{comp}: {why}"
    bak = POLICY_XML + ".anubee-bak"
    if "OK" not in adb.su(f"cp -p {q(POLICY_XML)} {q(bak)} && echo OK"):
        return f"{comp}: could not back up {POLICY_XML}"
    tmp = POLICY_XML + ".new"
    if adb.exec_in("su -c " + q(f"cat > {q(tmp)}"), io.BytesIO(new.encode())) != 0:
        return f"{comp}: could not stage the edited policy file"
    if "OK" not in adb.su(f"cat {q(tmp)} > {q(POLICY_XML)} && rm -f {q(tmp)} && echo OK"):
        adb.su(f"cat {q(bak)} > {q(POLICY_XML)}")
        return f"{comp}: could not write the policy file (restored the backup)"
    say(f"removed the admin entry for {comp} from the policy file (backup at {bak})")
    return None


def _uninstall_added(adb, baseline, warnings):
    now = phonestate.snapshot(adb)
    added = [p[8:] for p in phonestate.diff(baseline, now).get("packages", {}).get("added", [])]
    if len(added) > phonestate.MAX_ADDED_UNINSTALL:
        warnings.append(f"{len(added)} packages appeared; refusing a mass uninstall, remove them by hand")
        return
    for p in added:
        if not PKG_RE.match(p):
            warnings.append(f"package with an odd name not uninstalled: {p!r}")
        elif "Success" not in adb.shell(f"pm uninstall {sh_quote(p)}"):
            warnings.append(f"could not uninstall {p}")


def _wait_boot(adb, clock) -> bool:
    for _ in range(BOOT_TRIES):
        clock.sleep(3)
        try:
            if adb.state() == "device" and adb.shell("getprop sys.boot_completed").strip() == "1":
                return True
        except Exception:  # noqa: BLE001 -- the phone is mid-reboot
            pass
    return False


def clean_main(cfg, adb, ask=input, *, discard=False, clock=None) -> int:
    """Bring the phone back to the baseline. 0 only if is_clean; 1 cannot start; 5 not clean; 6 a run on the
    phone could not be collected (nothing deleted, sample disabled)."""
    clock = clock or SystemClock()
    q, dev = sh_quote, cfg.dev_dir
    try:
        baseline = phonestate.load_baseline(cfg.profile_dir)
    except ValueError as e:
        print(f"clean: {e}", file=sys.stderr)
        return 1
    if baseline is None:
        print("clean: no clean-phone baseline: run anubee setup first", file=sys.stderr)
        return 1
    if adb.state() != "device":
        print("clean: the phone is not reachable over adb (state is not 'device')", file=sys.stderr)
        return 1
    rc = 0
    if not _jail_on(adb):
        print("clean: WARNING: the network jail could not be verified", file=sys.stderr)
        rc = 5
    _stop_tracer(adb, clock)
    have = adb.su(f"test -e {q(dev + '/run.jsonl')} -o -e {q(dev + '/run.jsonl.marks')} "
                  f"-o -d {q(dev + '/run.jsonl.payloads')} && echo y || echo n").strip()
    if have not in ("y", "n"):
        print(f"clean: could not tell whether {dev} on the phone holds a run; nothing deleted", file=sys.stderr)
        return EXIT_COLLECT
    warnings = []
    if have == "y":
        if discard:
            print(f"clean: --discard: the run in {dev} on the phone is deleted without being collected")
        else:
            run_dir = Path(cfg.runs_dir) / f"{clock.now():%Y%m%d-%H%M%S}-recovered"
            with tempfile.TemporaryDirectory(prefix="anubee-clean-") as td:
                collected = _collect(adb, cfg, run_dir, Path(td), warnings)
            for w in warnings:
                print(f"[clean] warning: {w}", file=sys.stderr)
            if not collected:
                now = phonestate.snapshot(adb)
                for p in phonestate.diff(baseline, now).get("packages", {}).get("added", []):
                    for w in phonestate.quarantine(adb, p[8:]):
                        print(f"[clean] warning: {w}", file=sys.stderr)
                print(f"clean: could not collect the run; it stays on the phone in {dev} and the sample is disabled, "
                      "not uninstalled. Retry, or pass --discard to delete it.", file=sys.stderr)
                return EXIT_COLLECT
            print(f"clean: recovered the run into {run_dir}")
    warnings = phonestate.cleanup(adb, None, baseline, phonestate.snapshot(adb))
    warnings = [w for w in warnings if not w.startswith("the before-snapshot had no packages")]
    _uninstall_added(adb, baseline, warnings)
    # an admin the normal route could not remove blocks its uninstall: root route, then a reboot
    admins = phonestate.diff(baseline, phonestate.snapshot(adb)).get("device_admins", {}).get("added", [])
    edited = []
    for a in admins:
        comp = a[len("admin=ComponentInfo{"):-1]
        why = remove_admin_root(adb, comp)
        if why:
            warnings.append(why)
        else:
            edited.append(comp)
    if edited:
        print("clean: a reboot is required before the device admin(s) are gone and the sample can be uninstalled.")
        if _yes(ask("Reboot the phone now (adb reboot)? [y/N] ")):
            adb.su("reboot")
            if _wait_boot(adb, clock):
                _jail_on(adb)
                _uninstall_added(adb, baseline, warnings)
            else:
                warnings.append("the phone did not come back after the reboot")
        else:
            print("clean: reboot required: reboot the phone, then run anubee clean again", file=sys.stderr)
    if have == "y" or discard:
        adb.su(f"rm -rf {q(dev)}")
    for w in warnings:
        print(f"[clean] warning: {w}", file=sys.stderr)
    ok, issues = phonestate.is_clean(adb, baseline)
    if not ok:
        print("clean: THE PHONE IS NOT CLEAN: " + "; ".join(issues), file=sys.stderr)
        return 5
    if rc == 0:
        print("clean: the phone matches the baseline")
    return rc


# ---- report ---------------------------------------------------------------------------------

def report_main(run_dir, cfg=None) -> int:
    """Rebuild report.html in a run dir with the current merged profile (base + device layer)."""
    cfg = cfg or config.load()
    rd = Path(run_dir)
    if not (rd / "run.jsonl").is_file():
        print(f"report: {rd} has no run.jsonl", file=sys.stderr)
        return 2

    def text(name):
        try:
            return (rd / name).read_text(errors="replace")
        except OSError:
            return ""
    try:
        fm = _load_findings()
        prof, name, warns = profiles.load_merged(cfg.profile_dir)
        for w in warns:
            print(f"report: warning: {w}", file=sys.stderr)
        meta_text = text("meta.txt")
        pkg = next((l.partition("=")[2].strip() for l in meta_text.splitlines() if l.startswith("package=")), "") or None
        html = fm.build_html(str(rd / "run.jsonl"), prof, marks_text=text("run.jsonl.marks") or None,
                             meta=fm.parse_meta(meta_text), badging=fm.parse_badging(text("badging.txt")),
                             static_apk=None, pkg=pkg)
        (rd / "report.html").write_text(html, encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        print(f"report: could not build the report: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print(f"report: {rd / 'report.html'} (profile: {name})")
    return 0
