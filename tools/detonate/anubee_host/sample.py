"""Sample intake: path or sha256 -> one APK in a temp dir, read-only on the original.
The sample is never executed here: archives are only extracted (into tmp), and the
tools run on it are aapt/apksigner/zipalign/7z through the injectable runner."""
import hashlib
import os
import re
import shutil
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path

from . import apk_repair

SAMPLES_DIR = "~/anubee-lab/samples"
MAX_BYTES = 1 << 30
MAX_MEMBERS = 10000
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_BADGING_PKG = re.compile(r"package: name='([^']*)'")


class SampleError(Exception):
    pass


@dataclass
class Prepared:
    apk: Path
    sha256: str
    pkg: "str | None"
    resigned: bool
    badging: str


def _run(runner, argv, env=None):
    kw = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    if env is not None:
        kw["env"] = env
    r = runner(argv, **kw)
    out = r.stdout or b""
    if isinstance(out, bytes):
        out = out.decode("utf-8", "replace")
    return r.returncode, out


def safe_member(name: str) -> bool:
    """False for absolute, drive-lettered, backslashed, empty or '..' member names."""
    if not name or "\0" in name or "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return False
    return ".." not in name.split("/")


def _is_symlink(info) -> bool:
    return ((info.external_attr >> 16) & 0o170000) == 0o120000


def resolve(sample, samples_dir=None) -> Path:
    s = str(sample)
    if SHA256_RE.match(s) and not os.path.exists(s):
        base = Path(os.path.expanduser(samples_dir or SAMPLES_DIR))
        return base / (s.lower() + ".zip")
    return Path(s)


def _check_listing(infos):
    if len(infos) > MAX_MEMBERS:
        raise SampleError("archive has too many members")
    if sum(i.file_size for i in infos) > MAX_BYTES:
        raise SampleError("archive expands past the size limit")
    for i in infos:
        if not safe_member(i.filename):
            raise SampleError(f"unsafe member name in archive: {i.filename!r}")
        if _is_symlink(i):
            raise SampleError(f"symlink member in archive: {i.filename!r}")


def _walk_checked(dest: Path) -> list:
    """All files under dest; refuses links and anything resolving outside dest."""
    root = os.path.realpath(dest)
    files = []
    for dp, dns, fns in os.walk(dest):
        for n in dns + fns:
            p = os.path.join(dp, n)
            if os.path.islink(p) or not os.path.realpath(p).startswith(root + os.sep):
                raise SampleError(f"link or escaping path in extracted sample: {n!r}")
        files += [Path(dp) / n for n in fns]
    return files


def _extract_archive(archive: Path, dest: Path, password, runner):
    dest.mkdir(parents=True, exist_ok=True)
    encrypted = False
    try:
        with zipfile.ZipFile(archive) as z:
            infos = z.infolist()
            _check_listing(infos)
            encrypted = any(i.flag_bits & 1 for i in infos)
            if not encrypted:
                root = os.path.realpath(dest)
                for i in infos:
                    if i.is_dir():
                        continue
                    target = os.path.realpath(os.path.join(dest, i.filename))
                    if not target.startswith(root + os.sep):
                        raise SampleError(f"unsafe member name in archive: {i.filename!r}")
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with z.open(i) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
    except zipfile.BadZipFile as e:
        raise SampleError(f"not a readable zip: {e}")
    if encrypted:
        try:
            rc, out = _run(runner, ["7z", "x", f"-p{password}", f"-o{dest}", "-y", os.path.abspath(archive)])
        except OSError as e:
            raise SampleError(f"7z not available: {e}")
        if rc != 0:
            raise SampleError("could not extract the sample (wrong password?)")
    files = _walk_checked(dest)
    if sum(f.stat().st_size for f in files) > MAX_BYTES:
        raise SampleError("extracted sample exceeds the size limit")
    return files


def _badging(runner, apk):
    try:
        rc, out = _run(runner, ["aapt", "dump", "badging", str(apk)])
    except OSError:
        return None, ""
    m = _BADGING_PKG.search(out) if rc == 0 else None
    pkg = m.group(1) if m and PKG_RE.match(m.group(1)) else None
    return pkg, out


def prepare(sample, tmp: Path, password="infected", *, runner=subprocess.run, samples_dir=None,
            keystore=None, ks_pass="anubeelab") -> Prepared:
    tmp = Path(tmp)
    src = resolve(sample, samples_dir)
    if not src.is_file():
        raise SampleError(f"no such sample: {src.name}")
    ext = src.suffix.lower()
    if ext == ".apk":
        apk = tmp / "sample.apk"
        shutil.copyfile(src, apk)
    elif ext == ".zip":
        files = _extract_archive(src, tmp / "extract", password, runner)
        apks = [f for f in files if f.suffix.lower() == ".apk"]
        if len(apks) != 1:
            raise SampleError(f"the archive must hold exactly one .apk, found {len(apks)}")
        apk = apks[0]
    else:
        raise SampleError("a sample is a .apk, a .zip holding one, or a 64-hex sha256")
    h = hashlib.sha256()
    with open(apk, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    sha = h.hexdigest()
    if SHA256_RE.match(str(sample)) and not os.path.exists(str(sample)):
        want = str(sample).lower()
        zh = hashlib.sha256()
        with open(src, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                zh.update(chunk)
        if want not in (sha, zh.hexdigest()):
            raise SampleError(f"sha256 mismatch: the file for {want[:12]} holds a different sample")
    pkg, badging = _badging(runner, apk)
    resigned = False
    try:
        rc, _ = _run(runner, ["apksigner", "verify", "--min-sdk-version", "24", str(apk)])
    except OSError as e:
        raise SampleError(f"apksigner not available: {e}")
    if rc != 0:
        if not keystore:
            raise SampleError("sample is unsigned and no lab keystore is configured")
        repaired, aligned, signed = tmp / "repaired.apk", tmp / "aligned.apk", tmp / "signed.apk"
        try:
            apk_repair.repair(apk, repaired)
        except (ValueError, OSError, zipfile.BadZipFile) as e:
            raise SampleError(f"could not rebuild the sample: {e}")
        rc, _ = _run(runner, ["zipalign", "-f", "-p", "4", str(repaired), str(aligned)])
        if rc != 0 or not aligned.exists():
            shutil.copyfile(repaired, aligned)
        env = dict(os.environ, ANUBEE_KS_PASS=ks_pass)
        rc, out = _run(runner, ["apksigner", "sign", "--min-sdk-version", "24", "--ks", str(keystore),
                                "--ks-pass", "env:ANUBEE_KS_PASS", "--ks-key-alias", "lab",
                                "--out", str(signed), str(aligned)], env=env)
        if rc != 0 or not signed.exists() or signed.stat().st_size == 0:
            raise SampleError("could not sign the sample with the lab key")
        if pkg is None:
            pkg, badging2 = _badging(runner, signed)
            badging = badging or badging2
        apk, resigned = signed, True
    return Prepared(apk=apk, sha256=sha, pkg=pkg, resigned=resigned, badging=badging)
