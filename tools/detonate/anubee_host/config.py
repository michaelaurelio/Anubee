"""Lab config (JSON on disk) and owner-only secret storage."""
import json
import os
import stat
import sys
import tempfile
from dataclasses import asdict, dataclass, fields
from pathlib import Path

LAB_HOME = "~/anubee-lab"
DEFAULT_PATH = LAB_HOME + "/lab.json"
_PATH_FIELDS = ("runs_dir", "profile_dir", "keystore", "fakenet_log")


def _home(sub=""):
    return os.path.expanduser(LAB_HOME + sub)


@dataclass
class LabConfig:
    lab_ip: str = "192.168.137.1"
    wifi_if: str = "wlan0"
    ssid: str = ""
    hotspot_mode: str = "windows"  # or "router"
    runs_dir: str = _home("/runs")
    profile_dir: str = _home()
    dev_dir: str = "/data/local/tmp/lab"
    anubee_path: str = "/data/local/tmp/anubee"
    keystore: str = _home("/lab.keystore")
    fakenet_log: str = _home("/fakenet.jsonl")
    python_win: str = ""
    router_attested: bool = False   # typed attestation at setup: the router has no WAN/internet cable
    router_attested_at: str = ""


def load(path=DEFAULT_PATH):
    p = Path(os.path.expanduser(str(path)))
    if not p.exists():
        return LabConfig()
    with open(p) as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{p}: expected a JSON object")
    known = {f.name for f in fields(LabConfig)}
    unknown = sorted(set(data) - known)
    if unknown:
        raise ValueError(f"{p}: unknown key(s): {', '.join(unknown)}")
    for f in fields(LabConfig):
        want = bool if f.type is bool else str
        if f.name in data and not isinstance(data[f.name], want):
            raise ValueError(f"{p}: key {f.name!r} must be a {'boolean' if want is bool else 'string'}")
    for k in _PATH_FIELDS:
        if isinstance(data.get(k), str):
            data[k] = os.path.expanduser(data[k])
    return LabConfig(**data)


def save(cfg, path=DEFAULT_PATH):
    p = Path(os.path.expanduser(str(path)))
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".lab-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(asdict(cfg), f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _secret_path(name, dir):
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\0" in name:
        raise ValueError(f"invalid secret name: {name!r}")
    return Path(os.path.expanduser(str(dir))) / "secrets" / name


def store_secret(name, value, dir=LAB_HOME):
    p = _secret_path(name, dir)
    sd = p.parent
    if sd.is_symlink():
        raise ValueError(f"secrets dir {sd} is a symlink; refusing")
    if sd.exists():
        st = sd.stat()
        if st.st_uid != os.getuid():
            raise ValueError(f"secrets dir {sd} is owned by another user; refusing")
        if stat.S_IMODE(st.st_mode) != 0o700:
            os.chmod(sd, 0o700)
    else:
        sd.mkdir(mode=0o700, parents=True)
    tmp = p.parent / f".{name}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return p


def read_secret(name, dir=LAB_HOME):
    p = _secret_path(name, dir)
    if p.parent.is_symlink() or p.is_symlink():
        print(f"anubee: refusing to read secret {name!r}: symlink in path", file=sys.stderr)
        return None
    try:
        with open(p) as f:
            v = f.read()
    except FileNotFoundError:
        return None
    return v[:-1] if v.endswith("\n") else v
