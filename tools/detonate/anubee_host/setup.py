"""setup, relearn, clean and report: the lab's one-time install, noise learning and recovery.
Setup is the only place that joins the phone to the lab Wi-Fi and installs the network jail.
Every phone action goes through Adb; every host action through an injectable seam."""
import getpass as getpass_mod
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from . import config, phonestate, profiles
from .adb import phone_cmd, sh_quote
from .preflight import check_main
from .run import (JOIN_TIMEOUT, PKG_RE, SystemClock, _load_findings, collect_run, remove_work_dir,
                  stop_tracer)

HERE = Path(__file__).resolve().parent
PHONE_DIR = HERE.parent / "phone"
DEFAULT_ANUBEE_BIN = HERE.parents[2] / "build" / "anubee"
LAB_DIR = "/data/adb/anubee-lab"
HOOK_PATH = "/data/adb/service.d/anubee-lab-net.sh"
POLICY_XML = "/data/system/device_policies.xml"
INSTALL_HINT = {"adb": "adb", "aapt": "aapt", "apksigner": "apksigner", "zipalign": "zipalign",
                "7z": "p7zip-full", "python3": "python3", "keytool": "default-jre-headless"}
LAB_KS_PASS = "anubeelab"        # the lab keystore's default password (run.py signs with it unless a secret is stored)
# Generic root/hook manager tool names (no vendor names); matched against `pm list packages`.
GIVEAWAY_RE = re.compile(r"magisk|kitsune|supersu|kernelsu|ksu|apatch|lsposed|edxposed|xposed|zygisk|shamiko|riru|"
                         r"hidemyapplist|frida", re.I)
RELEARN_SKIP_RE = re.compile(r"settings|dialer|contacts|messag|phone|launcher|telecom|\.sms|\.mms", re.I)
RELEARN_APPS = 4
RELEARN_SECONDS = 90
START_TRIES = 30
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
    tmp = f"{dest}.tmp"
    rc = adb.exec_in("su -c " + sh_quote(f"cat > {sh_quote(tmp)}"), io.BytesIO(data))
    if rc != 0:
        raise RuntimeError(f"could not write {dest} on the phone: {getattr(adb, 'last_error', '')}")
    if adb.su(f"chmod {mode} {sh_quote(tmp)} && mv -f {sh_quote(tmp)} {sh_quote(dest)} && echo OK").strip() != "OK":
        raise RuntimeError(f"could not install {dest} on the phone")


def _drop_stale_cred(adb, who):
    f = sh_quote(f"{LAB_DIR}/hotspot.cred")
    if adb.su(f"test -e {f} && echo y || echo n").strip() != "n":
        print(f"{who}: warning: a leftover hotspot credential file was on the phone; removed", file=sys.stderr)
    adb.su(f"rm -f {f}")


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


def _ensure_keystore(cfg, runner) -> str | None:
    """Create the lab signing keystore once. The password goes to keytool through the environment only,
    never argv. Returns None when it exists or was created, else the reason it was not."""
    ks = Path(os.path.expanduser(str(cfg.keystore)))
    if ks.exists():
        return None
    pw = config.read_secret("keystore", cfg.profile_dir) or LAB_KS_PASS
    ks.parent.mkdir(parents=True, exist_ok=True)
    argv = ["keytool", "-genkeypair", "-alias", "lab", "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
            "-dname", "CN=anubee-lab", "-keystore", str(ks), "-storepass:env", "ANUBEE_KS_PASS",
            "-keypass:env", "ANUBEE_KS_PASS"]
    try:
        r = runner(argv, env=dict(os.environ, ANUBEE_KS_PASS=pw), stdin=subprocess.DEVNULL,
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        return f"keytool did not run ({type(e).__name__})"
    if r.returncode != 0 or not ks.exists():
        return f"keytool failed (status {r.returncode})"
    os.chmod(ks, 0o600)
    return None


def _detect_python_win(runner) -> str:
    """The Windows python found by `where.exe python`, as a path usable from WSL; '' when none."""
    def run1(argv):
        r = runner(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
        return r.stdout.decode("utf-8", "replace").replace("\r", "") if r.returncode == 0 else ""
    try:
        lines = [l.strip() for l in run1(["where.exe", "python"]).splitlines() if l.strip()]
        if not lines:
            return ""
        try:
            return run1(["wslpath", "-u", lines[0]]).strip() or lines[0]
        except (OSError, subprocess.SubprocessError):
            return lines[0]
    except (OSError, subprocess.SubprocessError):
        return ""


def _parse_cred(text):
    m = re.search(r"^\s*(?:password|passphrase|key)\s*[:=]\s*(\S.*?)\s*$", text or "", re.I | re.M)
    return m.group(1) if m else None


def setup_main(cfg, adb, host, ask=input, *, getpass=getpass_mod.getpass, which=shutil.which, check=check_main,
               sleep=time.sleep, cfg_path=config.DEFAULT_PATH, anubee_bin=None, phone_dir=None, relearn=None,
               runner=subprocess.run, now=datetime.now, make_host=None) -> int:
    pdir = Path(phone_dir) if phone_dir else PHONE_DIR
    binary = Path(anubee_bin) if anubee_bin else DEFAULT_ANUBEE_BIN
    # 1. host tools
    missing = [t for t in INSTALL_HINT if not which(t)]
    if missing:
        print("setup: missing tools: " + ", ".join(missing) + "; install: " +
              " ".join(INSTALL_HINT[t] for t in missing), file=sys.stderr)
        return 1
    # 2. lab network settings
    _say("press Enter to keep the [default] value")
    ssid = ask(f"hotspot SSID [{cfg.ssid}]: ").strip() or cfg.ssid
    _say("hotspot mode: 'windows' (recommended on Windows/WSL; uses Windows Mobile Hotspot) "
         "or 'router' (dedicated router with WAN cable unplugged)")
    mode = ask(f"hotspot mode (windows/router) [{cfg.hotspot_mode}]: ").strip().lower() or cfg.hotspot_mode
    if not ssid or "\n" in ssid or "\0" in ssid:
        print("setup: an SSID is required", file=sys.stderr)
        return 1
    if mode not in ("windows", "router"):
        print("setup: hotspot mode must be windows or router", file=sys.stderr)
        return 1
    try:
        ipaddress.IPv4Address(cfg.lab_ip)
    except ValueError:
        print(f"setup: lab_ip {cfg.lab_ip!r} is not an IPv4 address", file=sys.stderr)
        return 1
    if not _IF_RE.match(cfg.wifi_if):
        print(f"setup: wifi_if {cfg.wifi_if!r} is not an interface name", file=sys.stderr)
        return 1
    if mode == "windows" and not cfg.python_win:
        found = _detect_python_win(runner)
        typed = ask(f"Windows python for the fake internet [{found or 'not found'}]: ").strip()
        cfg.python_win = typed or found
        if not cfg.python_win:
            print("setup: windows mode needs a Windows python (python_win) to run the fake internet",
                  file=sys.stderr)
            return 1
    if mode == "router" and not cfg.router_attested:
        if not _yes(ask("Router mode: the router must have no WAN/internet cable, or a sample can reach the "
                        "internet. Type 'yes' to attest that it has none: "), strict=True):
            print("setup: not attested; router mode is refused", file=sys.stderr)
            return 1
        cfg.router_attested, cfg.router_attested_at = True, now().isoformat(timespec="seconds")
    cfg.ssid, cfg.hotspot_mode = ssid, mode
    if make_host is not None:              # the host follows the mode chosen now, not the one in lab.json
        host = make_host(cfg)
        if host is None:
            return 1
    config.save(cfg, cfg_path)
    try:
        # 3. lab dir (root-only), anubee
        if adb.su(f"mkdir -p {LAB_DIR} && chmod 700 {LAB_DIR} && echo OK").strip() != "OK":
            raise RuntimeError(f"could not create {LAB_DIR} on the phone")
        _push(adb, binary.read_bytes(), cfg.anubee_path, "755")
        # 4. jail scripts, lab.conf, boot hook
        _push(adb, (pdir / "lab-net.sh").read_bytes(), f"{LAB_DIR}/lab-net.sh", "755")
        boot = (pdir / "lab-net-boot.sh").read_bytes()
        _push(adb, boot, f"{LAB_DIR}/lab-net-boot.sh", "755")
        _push(adb, f"LAB={cfg.lab_ip}\nIF={cfg.wifi_if}\n".encode(), f"{LAB_DIR}/lab.conf", "600")
        adb.su("mkdir -p /data/adb/service.d")
        _push(adb, boot, HOOK_PATH, "755")
        # run the watchdog now (detached: su stays attached to its child otherwise)
        # only if none runs ('[l]' keeps pgrep from matching its own shell); never the boot-time lock reset
        pg = adb.su("pgrep -f '[l]ab-net-boot.sh|[a]nubee-lab-net.sh' || echo none").strip()
        if not (pg == "none" or re.fullmatch(r"\d+(\s+\d+)*", pg)):
            print(f"setup: warning: could not tell whether the jail watchdog is running (pgrep said {pg[:60]!r}); "
                  "not starting a second one", file=sys.stderr)
        if pg == "none":
            th = threading.Thread(target=lambda: adb.su(
                f"cd / && LAB_NET_NO_RESET=1 setsid sh {LAB_DIR}/lab-net-boot.sh > /dev/null 2>&1 < /dev/null &"),
                daemon=True)
            th.start()
            th.join(START_JOIN)
    except (OSError, RuntimeError) as e:
        print(f"setup: {e}", file=sys.stderr)
        return 1
    # 5. clear the off flag, jail on (fails closed: no join without a verified jail)
    if not _jail_on(adb):
        print("setup: the network jail did not come up (lab-net.sh on/check failed); not joining Wi-Fi",
              file=sys.stderr)
        return 1
    _say("network jail installed and on; the watchdog was started. The root manager must run scripts in "
         "/data/adb/service.d at boot (enable that in KernelSU/Magisk) or the jail is not re-applied after a reboot")
    _drop_stale_cred(adb, "setup")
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
        try:
            snap = phonestate.snapshot(adb)
        except phonestate.Unknown as e:
            print(f"setup: no baseline taken: {e}", file=sys.stderr)
            return 1
        phonestate.save_baseline(cfg.profile_dir, snap)
        _say("baseline of the clean phone stored")
    else:
        _say("checking phone state against baseline...")
        clean, issues = phonestate.is_clean(adb, baseline)
        if not clean:
            print("setup: the phone differs from the stored baseline (" + "; ".join(issues) +
                  "); not joining Wi-Fi. Run anubee mod lab clean first.", file=sys.stderr)
            return 1
    # 7. hotspot, credential, join
    _say(f"starting {mode} hotspot...")
    out = host.start_hotspot()
    cred = config.read_secret("hotspot", cfg.profile_dir) or _parse_cred(out if isinstance(out, str) else "")
    if not cred:
        cred = getpass("hotspot password (not shown): ")
    if not cred:
        print("setup: no hotspot password given", file=sys.stderr)
        return 1
    config.store_secret("hotspot", cred, cfg.profile_dir)
    _say(f"joining lab Wi-Fi ({ssid})...")
    try:
        _join_wifi(adb, ssid, cred)
    except Exception as e:  # noqa: BLE001
        print(f"setup: could not join the lab Wi-Fi: {type(e).__name__}", file=sys.stderr)
        return 1
    sleep(8)
    # 8. check
    _say("verifying lab isolation...")
    if check(adb, cfg, host) != 0:
        print("setup: the lab check failed after the join", file=sys.stderr)
        return 1
    # 9. root-hiding giveaways: once
    names = [l[8:] for l in adb.su("pm list packages").splitlines() if l.startswith("package:")]
    hits = sorted(n for n in names if GIVEAWAY_RE.search(n))
    if hits:
        _say("root/hook tools a sample could look for are installed on this phone (giveaways):")
        for h in hits:
            print(f"  {h}")
        _say("samples often stay dormant or exit if they detect root/hook apps. "
             "Choose y to continue setup (recommended if you already hide them or accept the risk), "
             "or N to stop setup now so you can remove/hide them first.")
        if not _yes(ask("Continue with these installed? [y/N] ")):
            print("setup: stopped by you; the jail and baseline are in place", file=sys.stderr)
            return 1
    # 10. optional secrets
    _say("the lab keystore re-signs repaired/unsigned APKs so Android will install them "
         "(anubee creates one with a default password if you skip this). Recommended: N unless you want a custom password.")
    if _yes(ask("Set a keystore password for re-signing samples? [y/N] ")):
        pw = getpass("keystore password (not shown): ")
        if pw:
            if Path(os.path.expanduser(str(cfg.keystore))).exists():
                print("setup: the lab keystore already exists with its old password, so the new one was not stored; "
                      "delete the keystore and re-run setup to create one with a new password", file=sys.stderr)
            else:
                config.store_secret("keystore", pw, cfg.profile_dir)
    _say("only needed if you want to fetch samples by 64-hex sha256 from MalwareBazaar "
         "(not needed for local .apk/.zip files). Recommended: N unless you pull by hash.")
    if _yes(ask("Store a MalwareBazaar key? [y/N] ")):
        key = getpass("MalwareBazaar key (not shown): ")
        if key:
            config.store_secret("malwarebazaar", key, cfg.profile_dir)
    why = _ensure_keystore(cfg, runner)
    if why:
        print(f"setup: could not create the lab signing keystore {cfg.keystore}: {why}; unsigned samples "
              "cannot be re-signed until it exists", file=sys.stderr)
        return 1
    # 11. relearn
    _say("relearn traces a few preinstalled apps (~6 min) to learn this phone's normal noise "
         "so reports highlight only real sample behavior. Recommended: y for best results (can also be run later).")
    if _yes(ask("Run relearn now (trace a few preinstalled apps for the device noise layer)? [y/N] ")):
        return (relearn or relearn_main)(cfg, adb, host, None)
    _say("setup done; run anubee mod lab check, then anubee mod lab detonate <sample>")
    return 0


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
        adb.su(phone_cmd(["mod", "mark", "launch", "--file", marks], anubee=cfg.anubee_path))
        adb.shell(f"am start -n {q(act[-1].strip())}")
        clock.sleep(RELEARN_SECONDS)
    except Exception as e:  # noqa: BLE001
        warnings.append(f"{type(e).__name__}: {e}")
        return_ok = False
    else:
        return_ok = True
    finally:
        if th is not None:
            th.join(JOIN_TIMEOUT)         # a slow start must not bring the tracer up after the stop
        stuck = stop_tracer(adb, cfg, clock) if launched else False
        adb.shell(f"am force-stop {q(pkg)}")
    if not return_ok or not started:
        return False
    if stuck:
        warnings.append("anubee may still be running after SIGINT: nothing collected or deleted")
        return False
    if not collect_run(adb, cfg, run_dir, tmp, warnings, _say, ["run.jsonl", "run.jsonl.marks"]):
        return False
    if remove_work_dir(adb, cfg, warnings):
        warnings.append("a late tracer was interrupted")
        return False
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
        print("relearn: no clean-phone baseline: run anubee mod lab setup first", file=sys.stderr)
        return 4
    clean, issues = phonestate.is_clean(adb, baseline)
    if not clean:
        print("relearn: the phone is not clean (" + "; ".join(issues) + "): run anubee mod lab clean", file=sys.stderr)
        return 4
    left = adb.su(f"test -e {sh_quote(cfg.dev_dir + '/run.jsonl')} && echo y || echo n").strip()
    if left != "n":
        print(f"relearn: {cfg.dev_dir} on the phone holds an earlier run or could not be checked: run anubee mod lab clean",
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

def _stop_all(adb, cfg, clock) -> bool:
    """Stop any anubee on the phone, escalating to SIGKILL. True = still running."""
    if not stop_tracer(adb, cfg, clock):
        return False
    adb.su("kill -INT $(pidof anubee)")
    clock.sleep(2)
    if adb.su("pidof anubee || echo none").strip() == "none":
        return False
    adb.su("kill -9 $(pidof anubee)")
    clock.sleep(1)
    return adb.su("pidof anubee || echo none").strip() != "none"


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
    if after != [b for b in before if b != comp]:
        return None, "the edit would change more than the one admin entry"
    return new, None


def _sha(adb, path):
    out = adb.su(f"sha256sum {sh_quote(path)} | cut -d' ' -f1").strip()
    return out if re.fullmatch(r"[0-9a-f]{64}", out) else None


def _ok(adb, cmd) -> bool:
    return adb.su(cmd + " && echo OK").strip().splitlines()[-1:] == ["OK"]


def _edit_policy(adb, comp):
    """Remove comp's <admin> from the policy file. Text or ABX (converted with abx2xml/xml2abx when the phone
    has them, else refused; the ABX result is converted back and compared with the staged text). Atomic: built
    in <file>.new (a cp -p copy, so owner and mode carry over), mv'd over the original, verified by hash.
    Returns (why, warn): why is None when edited, else why it was left alone; warn is a loud problem to print."""
    q, P = sh_quote, POLICY_XML
    new, edit, txt, bak, chk = P + ".new", P + ".edit", P + ".txt", P + ".anubee-bak", P + ".chk"
    magic = adb.su(f"head -c 3 {q(P)}").strip()
    abx = magic.startswith("ABX")
    if abx:
        if adb.su("command -v abx2xml && command -v xml2abx && echo OK").strip().splitlines()[-1:] != ["OK"]:
            return "the policy file is binary (ABX) and abx2xml/xml2abx are not on the phone: left alone", None
    elif not magic.startswith("<"):
        return f"the policy file is in an unknown format ({magic!r}): left alone", None
    try:
        if abx:
            if not _ok(adb, f"abx2xml {q(P)} {q(txt)}"):
                return "abx2xml could not convert the policy file: left alone", None
        xml = adb.su(f"cat {q(txt if abx else P)}")
        out, why = _admin_policy_edit(xml, comp)
        if out is None:
            return why, None
        if not _ok(adb, f"cp -p {q(P)} {q(bak)}"):
            return f"could not back up {P}", None
        if adb.exec_in("su -c " + q(f"cat > {q(edit)}"), io.BytesIO(out.encode())) != 0:
            return "could not stage the edited policy file: original untouched", None
        if abx:
            built = _ok(adb, f"xml2abx {q(edit)} {q(new)}")
        else:
            built = _ok(adb, f"cp -p {q(P)} {q(new)} && cat {q(edit)} > {q(new)}")
        if not built or not _ok(adb, f"chown $(stat -c %u:%g {q(P)}) {q(new)} && chmod $(stat -c %a {q(P)}) {q(new)}"):
            return "could not build the new policy file: original untouched", None
        h = _sha(adb, new)
        if h is None or (not abx and h != hashlib.sha256(out.encode()).hexdigest()):
            return "the new policy file does not match what was staged: original untouched", None
        if abx:    # the binary form must read back as exactly what was staged
            if not _ok(adb, f"abx2xml {q(new)} {q(chk)}"):
                return "the new binary policy file could not be read back: original untouched", None
            try:
                same = ET.tostring(ET.fromstring(adb.su(f"cat {q(chk)}"))) == ET.tostring(ET.fromstring(out))
            except ET.ParseError:
                same = False
            if not same:
                return "the new binary policy file does not read back as the staged text: original untouched", None
        if not _ok(adb, f"mv {q(new)} {q(P)}"):
            return "could not move the new policy file into place: original untouched", None
        ctx_ok = _ok(adb, f"restorecon {q(P)}")
        if _sha(adb, P) != h:
            # mirror of the forward path: cp -p backup to .new, mv, restorecon, verify against the backup
            hb = _sha(adb, bak)
            back = (hb is not None and _ok(adb, f"cp -p {q(bak)} {q(new)}") and _ok(adb, f"mv {q(new)} {q(P)}")
                    and _ok(adb, f"restorecon {q(P)}") and _sha(adb, P) == hb)
            if back:
                return "the policy file did not verify after the move; the backup was restored and verified", None
            msg = (f"MANUAL RECOVERY NEEDED: {P} did not verify after the move and restoring {bak} did not verify "
                   f"either; check {P} against {bak} by hand before rebooting")
            print("clean: " + msg, file=sys.stderr)
            return msg, msg
        if not ctx_ok:
            return None, (f"restorecon failed on {P}: its SELinux label may be wrong; the phone may misbehave "
                          f"after a reboot (backup at {bak})")
        return None, None
    finally:
        adb.su(f"rm -f {q(new)} {q(edit)} {q(txt)} {q(chk)}")


def remove_admin_root(adb, comp, say=_say):
    """(status, message): status "dpm" the admin is gone (dpm worked); "edited" its entry was removed from the
    policy file and a reboot is required; "refused" nothing was changed in the policy file (message says why)."""
    q = sh_quote
    if not phonestate._COMP_RE.match(comp):
        return "refused", f"device admin with an odd name left alone: {comp!r}"
    if "OK" in adb.su(f"dpm remove-active-admin --user 0 {q(comp)} && echo OK"):
        return "dpm", ""
    pkg = comp.split("/")[0]
    qw = phonestate.quarantine(adb, pkg)        # checks the reply: a package that stayed enabled is refused
    if qw:
        return "refused", f"{comp}: " + "; ".join(qw)
    why, warn = _edit_policy(adb, comp)
    if why:
        return "refused", f"{comp}: {why}"
    if warn:
        print(f"clean: WARNING: {warn}", file=sys.stderr)
        return "edited", warn
    say(f"removed the admin entry for {comp} from the policy file (backup at {POLICY_XML}.anubee-bak)")
    return "edited", ""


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
    """Bring the phone back to the baseline. 0 only if is_clean; 1 cannot start; 5 not clean (or an error
    left the state unknown); 6 a run on the phone could not be collected (nothing deleted, sample disabled)."""
    try:
        return _clean(cfg, adb, ask, discard, clock or SystemClock())
    except Exception as e:  # noqa: BLE001
        print(f"clean: stopped by an error ({type(e).__name__}: {e}); the phone state is unknown, "
              "run anubee mod lab clean again", file=sys.stderr)
        return 5


def _quarantine_added(adb, baseline):
    for p in phonestate.diff(baseline, phonestate.snapshot(adb)).get("packages", {}).get("added", []):
        for w in phonestate.quarantine(adb, p[8:]):
            print(f"[clean] warning: {w}", file=sys.stderr)


def _clean(cfg, adb, ask, discard, clock) -> int:
    q, dev = sh_quote, cfg.dev_dir
    try:
        baseline = phonestate.load_baseline(cfg.profile_dir)
    except ValueError as e:
        print(f"clean: {e}", file=sys.stderr)
        return 1
    if baseline is None:
        print("clean: no clean-phone baseline: run anubee mod lab setup first", file=sys.stderr)
        return 1
    if adb.state() != "device":
        print("clean: the phone is not reachable over adb (state is not 'device')", file=sys.stderr)
        return 1
    rc = 0
    if not _jail_on(adb):
        print("clean: WARNING: the network jail could not be verified", file=sys.stderr)
        rc = 5
    _drop_stale_cred(adb, "clean")
    if _stop_all(adb, cfg, clock):
        _quarantine_added(adb, baseline)
        print(f"clean: anubee is still running on the phone; nothing was collected or deleted from {dev} and the "
              "sample is disabled, not uninstalled", file=sys.stderr)
        return EXIT_COLLECT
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
            need = []
            for n in ("run.jsonl", "run.jsonl.marks"):
                e = adb.su(f"test -e {q(dev + '/' + n)} && echo y || echo n").strip()
                if e == "y":
                    need.append(n)
                elif e != "n":
                    print(f"clean: could not tell whether {n} exists; nothing deleted", file=sys.stderr)
                    return EXIT_COLLECT
            run_dir = Path(cfg.runs_dir) / f"{clock.now():%Y%m%d-%H%M%S}-recovered"
            with tempfile.TemporaryDirectory(prefix="anubee-clean-") as td:
                collected = collect_run(adb, cfg, run_dir, td, warnings, _say, need)
            for w in warnings:
                print(f"[clean] warning: {w}", file=sys.stderr)
            warnings = []
            if not collected:
                _quarantine_added(adb, baseline)
                print(f"clean: could not collect the run; it stays on the phone in {dev} and the sample is disabled, "
                      "not uninstalled. Retry, or pass --discard to delete it.", file=sys.stderr)
                return EXIT_COLLECT
            print(f"clean: recovered the run into {run_dir}")
    warnings = phonestate.cleanup(adb, None, baseline, phonestate.snapshot(adb))
    _uninstall_added(adb, baseline, warnings)
    # an admin the normal route could not remove blocks its uninstall: dpm again, else the root route
    admins = phonestate.diff(baseline, phonestate.snapshot(adb)).get("device_admins", {}).get("added", [])
    edited, via_dpm = [], False
    for a in admins:
        status, msg = remove_admin_root(adb, a[len("admin=ComponentInfo{"):-1])
        if status == "dpm":
            via_dpm = True
        elif status == "edited":
            edited.append(a)
            if msg:             # edited, but with a loud problem (e.g. restorecon failed)
                rc = 5
        else:
            warnings.append(msg)
    if via_dpm:
        _uninstall_added(adb, baseline, warnings)
    if edited:
        print("clean: a reboot is required so Android clears the removed device admin(s) and the sample can be uninstalled. "
              "Recommended: y.")
        if _yes(ask("Reboot the phone now (adb reboot)? [y/N] ")):
            adb.su("reboot")
            if _wait_boot(adb, clock):
                if not _jail_on(adb):
                    print("clean: WARNING: the network jail could not be verified after the reboot", file=sys.stderr)
                    rc = 5
                _uninstall_added(adb, baseline, warnings)
            else:
                warnings.append("the phone did not come back after the reboot")
        else:
            print("clean: reboot required: reboot the phone, then run anubee mod lab clean again", file=sys.stderr)
    if have == "y" or discard:
        remove_work_dir(adb, cfg, warnings, tracer_launched=False)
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
