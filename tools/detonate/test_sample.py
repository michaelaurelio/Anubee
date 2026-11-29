#!/usr/bin/env python3
# Self-asserting tests for sample intake (synthetic zips and APKs only; fake tool runner).
# Run: python3 tools/detonate/test_sample.py  (no pytest dependency)
import os
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from anubee_host import sample  # noqa: E402

checks = 0
failures = 0


def check(cond, msg):
    global checks, failures
    checks += 1
    if not cond:
        failures += 1
        print(f"  FAIL: {msg}")


class R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout = rc, out.encode()


class Tools:
    """Fake aapt/apksigner/zipalign/7z. Records argv; `signed` decides apksigner verify."""
    def __init__(self, signed=True, pkg="com.example.sample", zip7=None):
        self.calls, self.signed, self.pkg, self.zip7 = [], signed, pkg, zip7

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        tool = argv[0]
        if tool == "aapt":
            if self.pkg is None:
                return R(1, "ERROR")
            return R(0, f"package: name='{self.pkg}' versionCode='1'\nuses-permission: name='android.permission.INTERNET'\n")
        if tool == "apksigner" and argv[1] == "verify":
            return R(0 if self.signed else 1)
        if tool == "zipalign":
            Path(argv[-1]).write_bytes(Path(argv[-2]).read_bytes())
            return R(0)
        if tool == "apksigner" and argv[1] == "sign":
            Path(argv[argv.index("--out") + 1]).write_bytes(b"signed")
            return R(0)
        if tool == "7z":
            dest = [a for a in argv if a.startswith("-o")][0][2:]
            if self.zip7:
                self.zip7(dest)
            return R(0)
        raise AssertionError(f"unexpected tool {argv}")


def make_zip(path, members, encrypted=False):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    if encrypted:   # flip the encryption flag bits in local + central headers (synthetic; content stays plain)
        raw = bytearray(Path(path).read_bytes())
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = 0
            while (i := raw.find(sig, i)) != -1:
                raw[i + off] |= 1
                i += 4
        Path(path).write_bytes(bytes(raw))


def make_apk(path, **members):
    make_zip(path, members or {"AndroidManifest.xml": b"x", "classes.dex": b"dex\n"})


def tree(root):
    out = set()
    for dp, dns, fns in os.walk(root):
        out |= {os.path.join(dp, n) for n in dns + fns}
    return out


def test_apk_path_is_copied_to_tmp():
    with tempfile.TemporaryDirectory() as d:
        src, tmp = Path(d) / "in" / "s.apk", Path(d) / "tmp"
        src.parent.mkdir()
        tmp.mkdir()
        make_apk(src)
        t = Tools()
        p = sample.prepare(src, tmp, runner=t)
        check(p.apk.parent == tmp and p.pkg == "com.example.sample" and not p.resigned, f"apk copied, pkg parsed: {p}")
        check(len(p.sha256) == 64 and "package: name=" in p.badging, "sha256 and badging")


def test_plain_zip_one_apk():
    with tempfile.TemporaryDirectory() as d:
        z, tmp = Path(d) / "s.zip", Path(d) / "tmp"
        tmp.mkdir()
        make_apk(Path(d) / "inner.apk")
        make_zip(z, {"x/inner.apk": (Path(d) / "inner.apk").read_bytes()})
        p = sample.prepare(z, tmp, runner=Tools())
        check(str(p.apk).startswith(str(tmp)) and p.apk.name == "inner.apk", f"extracted under tmp: {p.apk}")


def test_zip_rejects_hostile_members():
    for name in ("/abs/a.apk", "../evil.apk", "a/../../evil.apk", "C:/x.apk", "a\\b.apk"):
        with tempfile.TemporaryDirectory() as d:
            z, tmp = Path(d) / "s.zip", Path(d) / "tmp"
            tmp.mkdir()
            make_zip(z, {name: b"x"})
            try:
                sample.prepare(z, tmp, runner=Tools())
                check(False, f"{name!r} accepted")
            except sample.SampleError:
                check(True, "")
            check(not [x for x in tree(tmp) if os.path.isfile(x)] and not (Path(d) / "evil.apk").exists(), f"nothing written for {name!r}")


def test_zip_rejects_symlink_member():
    with tempfile.TemporaryDirectory() as d:
        z, tmp = Path(d) / "s.zip", Path(d) / "tmp"
        tmp.mkdir()
        with zipfile.ZipFile(z, "w") as zf:
            info = zipfile.ZipInfo("link.apk")
            info.external_attr = (0o120777 << 16)
            zf.writestr(info, "/etc/passwd")
        try:
            sample.prepare(z, tmp, runner=Tools())
            check(False, "symlink accepted")
        except sample.SampleError as e:
            check("symlink" in str(e), f"symlink refused: {e}")


def test_apk_count_must_be_one():
    for members, label in (({"a.txt": b"x"}, "none"), ({"a.apk": b"1", "b.apk": b"2"}, "two")):
        with tempfile.TemporaryDirectory() as d:
            z, tmp = Path(d) / "s.zip", Path(d) / "tmp"
            tmp.mkdir()
            make_zip(z, members)
            try:
                sample.prepare(z, tmp, runner=Tools())
                check(False, f"{label} apk accepted")
            except sample.SampleError as e:
                check("exactly one" in str(e), f"{label}: refused ({e})")


def test_encrypted_zip_uses_7z_runner():
    with tempfile.TemporaryDirectory() as d:
        z, tmp = Path(d) / "s.zip", Path(d) / "tmp"
        tmp.mkdir()
        make_zip(z, {"s.apk": b"placeholder"}, encrypted=True)

        def extract(dest):
            (Path(dest) / "s.apk").write_bytes(b"PK-fake")
        t = Tools(zip7=extract)
        p = sample.prepare(z, tmp, password="pw1", runner=t)
        seven = [c for c in t.calls if c[0] == "7z"]
        check(len(seven) == 1 and "-ppw1" in seven[0] and f"-o{tmp}/extract" in seven[0], f"7z argv: {seven}")
        check(p.apk.parent == tmp / "extract", "result under tmp/extract")


def test_7z_output_with_symlink_refused():
    with tempfile.TemporaryDirectory() as d:
        z, tmp = Path(d) / "s.zip", Path(d) / "tmp"
        tmp.mkdir()
        make_zip(z, {"s.apk": b"placeholder"}, encrypted=True)

        def extract(dest):
            os.symlink("/etc/hostname", os.path.join(dest, "s.apk"))
        try:
            sample.prepare(z, tmp, runner=Tools(zip7=extract))
            check(False, "symlink from 7z accepted")
        except sample.SampleError:
            check(True, "")


def test_resign_when_unsigned():
    with tempfile.TemporaryDirectory() as d:
        src, tmp = Path(d) / "s.apk", Path(d) / "tmp"
        tmp.mkdir()
        make_apk(src)
        t = Tools(signed=False)
        p = sample.prepare(src, tmp, runner=t, keystore="/ks/lab.keystore")
        order = [(c[0], c[1] if c[0] == "apksigner" else "") for c in t.calls]
        check(order == [("aapt", ""), ("apksigner", "verify"), ("zipalign", ""), ("apksigner", "sign")], f"order {order}")
        check(p.resigned and p.apk.name == "signed.apk", "resigned, signed apk returned")
        sign = [c for c in t.calls if c[:2] == ["apksigner", "sign"]][0]
        check("--ks" in sign and "/ks/lab.keystore" in sign and not any("anubeelab" in a for a in sign),
              f"keystore given, password not on argv: {sign}")


def test_signed_sample_not_resigned():
    with tempfile.TemporaryDirectory() as d:
        src, tmp = Path(d) / "s.apk", Path(d) / "tmp"
        tmp.mkdir()
        make_apk(src)
        t = Tools(signed=True)
        p = sample.prepare(src, tmp, runner=t)
        check(not p.resigned and not any(c[0] == "zipalign" for c in t.calls), "no resign when valid")


def test_unreadable_manifest_pkg_none():
    with tempfile.TemporaryDirectory() as d:
        src, tmp = Path(d) / "s.apk", Path(d) / "tmp"
        tmp.mkdir()
        make_apk(src)
        p = sample.prepare(src, tmp, runner=Tools(pkg=None))
        check(p.pkg is None, "no package when aapt fails")
        p = sample.prepare(src, tmp, runner=Tools(pkg="a';reboot;'"))
        check(p.pkg is None, "hostile package name from aapt is dropped")


def test_sha_lookup_uses_samples_dir_and_verifies_hash():
    import hashlib
    with tempfile.TemporaryDirectory() as d:
        sd, tmp = Path(d) / "samples", Path(d) / "tmp"
        sd.mkdir()
        tmp.mkdir()
        make_apk(Path(d) / "i.apk")
        apk_sha = hashlib.sha256((Path(d) / "i.apk").read_bytes()).hexdigest()
        make_zip(sd / f"{apk_sha}.zip", {"i.apk": (Path(d) / "i.apk").read_bytes()})
        p = sample.prepare(apk_sha, tmp, runner=Tools(), samples_dir=sd)
        check(p.apk.name == "i.apk" and p.sha256 == apk_sha, "sha resolved to <samples>/<sha>.zip, apk hash matches")
        zip_sha = hashlib.sha256((sd / f"{apk_sha}.zip").read_bytes()).hexdigest()
        (sd / f"{apk_sha}.zip").rename(sd / f"{zip_sha}.zip")
        try:
            sample.prepare("cd" * 32, tmp, runner=Tools(), samples_dir=sd)
            check(False, "missing sha accepted")
        except sample.SampleError:
            check(True, "")
        # a file named for one hash but holding another sample is refused
        (sd / f"{'ab' * 32}.zip").write_bytes((sd / f"{zip_sha}.zip").read_bytes())
        tmp2 = Path(d) / "tmp2"
        tmp2.mkdir()
        try:
            sample.prepare("ab" * 32, tmp2, runner=Tools(), samples_dir=sd)
            check(False, "hash mismatch accepted")
        except sample.SampleError as e:
            check("sha256" in str(e), f"mismatch refused: {e}")


def test_7z_input_refused():
    with tempfile.TemporaryDirectory() as d:
        z, tmp = Path(d) / "s.7z", Path(d) / "tmp"
        tmp.mkdir()
        make_zip(z, {"i.apk": b"x"})        # a perfectly extractable zip, but .7z input is not supported
        t = Tools()
        try:
            sample.prepare(z, tmp, runner=t)
            check(False, ".7z accepted")
        except sample.SampleError:
            check(not any(c[0] == "7z" for c in t.calls), "refused without running 7z")


def test_encrypted_zip_hostile_members_checked_before_7z():
    for name in ("../evil.apk", "/abs.apk"):
        with tempfile.TemporaryDirectory() as d:
            z, tmp = Path(d) / "s.zip", Path(d) / "tmp"
            tmp.mkdir()
            make_zip(z, {name: b"x"}, encrypted=True)
            t = Tools()
            try:
                sample.prepare(z, tmp, runner=t)
                check(False, f"{name} accepted")
            except sample.SampleError:
                check(not any(c[0] == "7z" for c in t.calls), f"{name}: 7z never ran")


def test_sample_never_written_outside_tmp():
    with tempfile.TemporaryDirectory() as d:
        src_dir, tmp = Path(d) / "in", Path(d) / "tmp"
        src_dir.mkdir()
        tmp.mkdir()
        make_apk(src_dir / "s.apk")
        os.chdir(d)
        before = tree(d) - tree(tmp)
        sample.prepare(src_dir / "s.apk", tmp, runner=Tools(signed=False), keystore="/k")
        after = tree(d) - tree(tmp)
        check(before == after, f"only tmp changed: {after - before}")
        check(tree(tmp) != set(), "tmp has the work files")


def test_apk_repair_caps_inflate():
    from anubee_host import apk_repair
    seen = []
    real = apk_repair.zlib.decompressobj

    class Spy:
        def __init__(self):
            self.o = real(-15)

        def decompress(self, data, max_length=0):
            seen.append(max_length)
            return self.o.decompress(data, max_length)
    with tempfile.TemporaryDirectory() as d:
        src, dst = Path(d) / "a.apk", Path(d) / "b.apk"
        with zipfile.ZipFile(src, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("classes.dex", b"A" * 5000)
        apk_repair.zlib.decompressobj = lambda wbits: Spy()
        try:
            apk_repair.repair(src, dst)
        finally:
            apk_repair.zlib.decompressobj = real
    check(seen and all(0 < m <= 5000 for m in seen), f"inflate bounded by the entry size: {seen}")


def test_apk_repair_roundtrip():
    from anubee_host import apk_repair
    with tempfile.TemporaryDirectory() as d:
        src, dst = Path(d) / "a.apk", Path(d) / "b.apk"
        make_zip(src, {"classes.dex": b"dex" * 10, "META-INF/CERT.RSA": b"sig", "resources.arsc": b"r"})
        n = apk_repair.repair(src, dst)
        names = zipfile.ZipFile(dst).namelist()
        check(n == 3 and "META-INF/CERT.RSA" not in names and zipfile.ZipFile(dst).read("classes.dex") == b"dex" * 10,
              f"repair keeps data and drops signature files: {names}")


def main():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print(f"test_sample: {checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
