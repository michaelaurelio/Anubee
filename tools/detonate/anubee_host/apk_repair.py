"""Rebuild an APK whose zip entries use anti-analysis tricks (bogus compression method,
fake encryption flag, fake compressed size) the way Android reads them: method 8 is
deflate; any other method is read as stored, file_size bytes.
The output is unsigned; sign it afterwards."""
import struct
import sys
import zipfile
import zlib

MAX_ENTRY = 1 << 29
_SIG_EXT = ("SF", "RSA", "DSA", "EC", "MF")


def repair(src, dst) -> int:
    """Write the rebuilt zip to dst; return the entry count. ValueError on a size mismatch."""
    with open(src, "rb") as f:
        raw = f.read()
    zin = zipfile.ZipFile(src)
    with zipfile.ZipFile(dst, "w") as zout:
        for i in zin.infolist():
            if i.filename.startswith("META-INF/") and i.filename.rsplit(".", 1)[-1] in _SIG_EXT:
                continue                                # old signature files are re-made by apksigner
            nl, el = struct.unpack("<HH", raw[i.header_offset + 26:i.header_offset + 30])
            start = i.header_offset + 30 + nl + el
            if i.compress_type == zipfile.ZIP_DEFLATED:
                data = zlib.decompressobj(-15).decompress(raw[start:start + max(i.compress_size, 1) + 65536],
                                                         min(max(i.file_size, 1), MAX_ENTRY))
            else:
                data = raw[start:start + i.file_size]
            if len(data) != i.file_size:
                raise ValueError(f"{i.filename}: got {len(data)} bytes, expected {i.file_size}")
            stored = i.filename == "resources.arsc" or i.filename.endswith(".so")
            zout.writestr(zipfile.ZipInfo(i.filename, date_time=(2020, 1, 1, 0, 0, 0)), data,
                          compress_type=zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED)
    return len(zin.infolist())


def main(argv) -> int:
    if len(argv) != 2:
        print("usage: apk_repair <in.apk> <out.apk>", file=sys.stderr)
        return 2
    try:
        n = repair(argv[0], argv[1])
    except (ValueError, OSError, zipfile.BadZipFile) as e:
        print(f"apk_repair: {e}", file=sys.stderr)
        return 1
    print(f"rebuilt {n} entries -> {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
