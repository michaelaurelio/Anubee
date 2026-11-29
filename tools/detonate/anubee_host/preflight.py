"""Preflight safety gate for `anubee detonate check`.

Fails closed: anything unparseable, empty or ambiguous counts as unsafe.
Parsers are pure; the phone is reached only through the Adb seam and the
computer-side lab (hotspot, fakenet) only through an injectable host object.
"""
import ipaddress
import os
import re
import secrets
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .adb import sh_quote
from .config import LabConfig, read_secret

JAIL_DIR = "/data/adb/anubee-lab"
JAIL_SCRIPT = JAIL_DIR + "/lab-net.sh"
OFF_FLAG = JAIL_DIR + "/off"
FAKENET_PORT = 8080
PROBE_IP = "93.184.216.34"
PING_IP = "1.1.1.1"
SETTLE = 12          # seconds to wait after a Wi-Fi reconnect
PROBE_TRIES = 4      # fakenet log is polled this many times, 1 s apart
_sleep = time.sleep


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    fatal: bool = True
    skip: bool = False


# ---- pure parsers ---------------------------------------------------------

def sim_states(getprop_value: str) -> list[str]:
    return [p.strip().upper() for p in getprop_value.strip().split(",") if p.strip()]


def sim_present(states) -> bool:
    """True unless every slot is ABSENT; an empty value is 'present' (fail closed)."""
    return not states or any(s != "ABSENT" for s in states)


def wifi_ssid(dumpsys_wifi: str):
    for line in dumpsys_wifi.splitlines():
        if "mWifiInfo" in line:
            m = re.search(r'\bSSID: "([^"]*)"', line)
            return m.group(1) if m else None
    return None


def tethering_active(dumpsys_tethering: str) -> bool:
    """True if any interface is tethered/local-only, or the output cannot be read as idle."""
    if "Tethering" not in dumpsys_tethering:
        return True
    seen_tethered = False
    for m in re.finditer(r"(?im)^\s*(Tethered|Local-only)\s+interfaces:\s*\[([^\]]*)\]", dumpsys_tethering):
        if m.group(1).lower() == "tethered":
            seen_tethered = True
        if m.group(2).strip():
            return True
    return not seen_tethered


def user0_unlocked(dumpsys_user: str) -> bool:
    for block in dumpsys_user.split("UserInfo{")[1:]:
        if block.startswith("0:"):
            m = re.search(r"State:\s*(\w+)", block)
            return bool(m) and m.group(1) == "RUNNING_UNLOCKED"
    return False


def setting_on(value: str) -> bool:
    """Fail closed: only '0', 'null' or empty is off."""
    return value.strip() not in ("0", "null", "")


# ---- hosts ----------------------------------------------------------------

def _tail(path, n=1 << 20):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - n))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _check_ip(ip):
    ipaddress.ip_address(ip)   # ValueError on anything that is not a bare IP
    return ip


def _ps_quote(s):
    return "'" + s.replace("'", "''") + "'"


class RouterHost:
    """Own router provides the Wi-Fi: no hotspot control; fakenet is a local python3 process."""

    def __init__(self, cfg: LabConfig, runner=subprocess.run):
        self.cfg, self.runner = cfg, runner

    def hotspot_up(self):
        return True

    def start_hotspot(self):
        pass

    def fakenet_up(self):
        try:
            with socket.create_connection((_check_ip(self.cfg.lab_ip), FAKENET_PORT), timeout=2):
                return True
        except OSError:
            return False

    def start_fakenet(self):
        script = str(Path(__file__).with_name("fakenet.py"))
        subprocess.Popen([sys.executable, script, _check_ip(self.cfg.lab_ip), self.cfg.fakenet_log],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        _sleep(3)

    def fakenet_contains(self, marker):
        return marker in _tail(self.cfg.fakenet_log)


class WindowsHost(RouterHost):
    """Windows hotspot + detached Windows python fakenet, driven through powershell.exe from WSL."""

    def _ps(self, command):
        r = self.runner(["powershell.exe", "-NoProfile", "-Command", command],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.stdout.decode("utf-8", "replace").replace("\r", "")

    def _win(self, path):
        r = self.runner(["wslpath", "-w", str(path)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return r.stdout.decode().strip() or str(path)

    def hotspot_up(self):
        ip = _check_ip(self.cfg.lab_ip)
        return ip in self._ps(f"Get-NetIPAddress -IPAddress {ip} -ErrorAction SilentlyContinue")

    def start_hotspot(self):
        ps1 = self._win(Path(__file__).with_name("hotspot.ps1"))
        r = self.runner(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1, "start"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.stdout.decode("utf-8", "replace")

    def fakenet_up(self):
        ip = _check_ip(self.cfg.lab_ip)
        return "up" in self._ps(
            f"if (Get-NetTCPConnection -LocalAddress {ip} -LocalPort {FAKENET_PORT} -State Listen "
            f"-ErrorAction SilentlyContinue) {{'up'}}")

    def start_fakenet(self):
        if not self.cfg.python_win:
            raise ValueError("python_win is not configured")
        ip = _check_ip(self.cfg.lab_ip)
        py = self._win(self.cfg.python_win)
        script = self._win(Path(__file__).with_name("fakenet.py"))
        log = self._win(self.cfg.fakenet_log)
        args = ",".join(_ps_quote('"' + a + '"') for a in (script, ip, log))
        self._ps(f"Start-Process -WindowStyle Hidden -FilePath {_ps_quote(py)} -ArgumentList {args}")
        _sleep(3)


# ---- the checks -----------------------------------------------------------

def _guard(name, fn, fatal=True):
    try:
        return fn()
    except Exception as e:   # host/adb misbehaviour is a failed check, never a crash
        return Check(name, False, f"error: {type(e).__name__}", fatal)


def run_checks(adb, cfg: LabConfig, host) -> list[Check]:
    out: list[Check] = []

    def add(c):
        out.append(c)
        return c.ok

    # 1-2: adb and root; the first failure here ends the run with no further adb calls
    st = _guard("adb", lambda: Check("adb", (s := adb.state()) == "device", f"state: {s or 'none'}"))
    if not add(st):
        return out
    rt = _guard("root", lambda: Check("root", (u := adb.su("id -u").strip()) == "0",
                                      "su works" if u == "0" else "root over adb not working"))
    if not add(rt):
        return out

    def unlocked():
        ok = user0_unlocked(adb.shell("dumpsys user"))
        return Check("unlocked", ok, "user 0 unlocked" if ok else "phone is locked since boot: unlock it with the PIN")
    add(_guard("unlocked", unlocked))

    def sim():
        v = adb.shell("getprop gsm.sim.state").strip()
        present = sim_present(sim_states(v))
        return Check("sim", not present, f"gsm.sim.state={v!r}" + (" (SIM present or unknown)" if present else ""))
    add(_guard("sim", sim))

    def setting(name, key):
        def f():
            v = adb.shell(f"settings get global {key}").strip()
            return Check(name, not setting_on(v), f"{key}={v!r}")
        return f
    add(_guard("mobile_data", setting("mobile_data", "mobile_data")))
    add(_guard("bluetooth", setting("bluetooth", "bluetooth_on")))

    def teth():
        active = tethering_active(adb.shell("dumpsys tethering"))
        return Check("tethering", not active, "tethering active or unreadable" if active else "no USB/Wi-Fi tethering")
    add(_guard("tethering", teth))

    def hotspot():
        if cfg.hotspot_mode == "router":
            return Check("hotspot", True, "router mode: not managed here", fatal=False, skip=True)
        if host.hotspot_up():
            return Check("hotspot", True, f"up on {cfg.lab_ip}")
        host.start_hotspot()
        up = host.hotspot_up()
        return Check("hotspot", up, "started" if up else f"not up on {cfg.lab_ip} after start")
    add(_guard("hotspot", hotspot))

    def fakenet():
        if host.fakenet_up():
            return Check("fakenet", True, "listening")
        host.start_fakenet()
        up = host.fakenet_up()
        return Check("fakenet", up, "started" if up else "did not start")
    add(_guard("fakenet", fakenet))

    def wifi():
        if not cfg.ssid:
            return Check("wifi", False, "no lab SSID configured: run anubee detonate setup")
        if wifi_ssid(adb.shell("dumpsys wifi")) == cfg.ssid:
            return Check("wifi", True, f"on {cfg.ssid}")
        cred = read_secret("hotspot", dir=cfg.profile_dir)
        if not cred:
            return Check("wifi", False, f"phone not on {cfg.ssid} and no stored lab credential: "
                                        "join it by hand or run anubee detonate setup")
        adb.su(f"cmd wifi connect-network {sh_quote(cfg.ssid)} wpa2 {sh_quote(cred)}")   # output never shown
        _sleep(SETTLE)
        ok = wifi_ssid(adb.shell("dumpsys wifi")) == cfg.ssid
        return Check("wifi", ok, f"reconnected to {cfg.ssid}" if ok else f"phone did not join {cfg.ssid}")
    add(_guard("wifi", wifi))

    def jail():
        if adb.su(f"test -e {OFF_FLAG} && echo OFF").strip():
            return Check("jail", False, "jail is switched off (off-flag set): run anubee detonate setup")
        if adb.su(f"sh {JAIL_SCRIPT} check && echo JAIL_OK").strip() != "JAIL_OK":
            return Check("jail", False, "jail missing, incomplete or not first: run anubee detonate setup")
        return Check("jail", True, "applied, first in chain, no off-flag")
    jail_ok = add(_guard("jail", jail))

    # active probes only once everything that could make them leak has passed
    if jail_ok and all(c.ok or not c.fatal for c in out):
        def probe():
            marker = f"lab-preflight-{secrets.token_hex(6)}.example"
            adb.shell(f"(printf 'GET /pf HTTP/1.0\\r\\nHost: %s\\r\\n\\r\\n' {sh_quote(marker)}; sleep 2) "
                      f"| timeout 5 nc {PROBE_IP} 80")
            seen = host.fakenet_contains(marker)
            for _ in range(PROBE_TRIES - 1):
                if seen:
                    break
                _sleep(1)
                seen = host.fakenet_contains(marker)
            return Check("leak probe: fakenet", seen,
                         "test connection reached fakenet" if seen else "test connection did not reach fakenet")
        add(_guard("leak probe: fakenet", probe))

        def ping():
            leaked = "LEAK" in adb.shell(f"ping -c1 -W2 {PING_IP} >/dev/null 2>&1 && echo LEAK; true")
            return Check("leak probe: ping", not leaked,
                         f"ping to {PING_IP} got out: jail broken" if leaked else f"ping to {PING_IP} blocked")
        add(_guard("leak probe: ping", ping))
    else:
        add(Check("leak probe", False, "not run: an earlier check failed, nothing is sent until the lab is verified"))

    def anubee():
        ok = adb.su(f"test -x {sh_quote(cfg.anubee_path)} && echo ANUBEE_OK").strip() == "ANUBEE_OK"
        return Check("anubee", ok, f"present at {cfg.anubee_path}" if ok else f"not executable at {cfg.anubee_path}")
    add(_guard("anubee", anubee))
    return out


def check_main(adb, cfg: LabConfig, host) -> int:
    results = run_checks(adb, cfg, host)
    for c in results:
        tag = "[skip]" if c.skip else "[ok]" if c.ok else "[FAIL]"
        print(f"{tag} {c.name}: {c.detail}")
    bad = [c for c in results if not c.ok and c.fatal]
    if bad:
        print(f"check: REFUSED, {len(bad)} failed ({', '.join(c.name for c in bad)})")
        return 1
    print(f"check: all {len(results)} checks passed, the lab is isolated")
    return 0
