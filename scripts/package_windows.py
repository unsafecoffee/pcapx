"""Create the portable x64 ZIP from a release build without any installers."""

import hashlib
import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-pc-windows-gnullvm"


def checksum(data):
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return struct.pack("!H", 65535 - total)


def samples():
    # Reuse the test capture writer and add checksums to these even-sized
    # Ethernet/IPv4 segments for manual verification in a packet analyzer.
    sys.path.insert(0, str(ROOT / "tests"))
    from test_cli import MARKER, classic, ng_packet, section, tcp

    def frame(*args, **kwargs):
        buf = bytearray(tcp(*args, **kwargs))
        buf[24:26] = checksum(buf[14:34])
        pseudo = buf[26:34] + struct.pack("!HH", 6, len(buf) - 34)
        buf[50:52] = checksum(pseudo + buf[34:])
        return bytes(buf)

    syn = [
        frame(99, flags=2),
        frame(199, flags=18, rev=True, ack=100),
        frame(100, flags=16, ack=200),
    ]
    data = b"AB" + MARKER + b"CDEFGHIJKL"
    reply = frame(200, b"OK!!", rev=True, ack=116)
    left = syn + [frame(100, data[:4], ack=200), frame(104, data[4:], ack=200), reply]
    right = syn + [frame(100, data[:8], ack=200), frame(110, data[10:], ack=200), reply]
    ng = section("<", [(1, 6, 0, 65535)])
    for i, packet in enumerate(right):
        ng += ng_packet("<", packet, ticks=1000001 + i)
    return classic(left), ng


def notices(packages):
    parts = []
    for item in packages:
        if item["name"] == "pcapx":
            continue
        parts.append(f"{item['name']} {item['version']}   {item['license']}")
        base = Path(item["manifest_path"]).parent
        licenses = sorted(
            f
            for f in base.iterdir()
            if f.name.lower().startswith("license") and f.is_file()
        )
        if not licenses:
            raise ValueError(f"missing license for {item['name']}")
        for path in licenses:
            parts.append(path.read_text(encoding="utf-8"))
    return "\n\n".join(parts)


def main():
    proc = subprocess.run(
        [
            "cargo",
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--filter-platform",
            TARGET,
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
    )
    meta = json.loads(proc.stdout)
    version = next(p["version"] for p in meta["packages"] if p["name"] == "pcapx")
    exe = Path(meta["target_directory"]) / TARGET / "release" / "pcapx.exe"
    dest = ROOT / "dist" / f"pcapx-{version}-windows-x64-portable.zip"
    dest.parent.mkdir(exist_ok=True)
    readme = (ROOT / "WINDOWS.txt").read_text(encoding="utf-8")
    if not readme.startswith(f"pcapx {version} "):
        raise ValueError("update WINDOWS.txt for this release")
    left, right = samples()
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.write(exe, "pcapx.exe")
        archive.write(ROOT / "LICENSE", "LICENSE")
        archive.writestr("README.txt", readme.replace("\n", "\r\n").encode("utf-8-sig"))
        archive.writestr("samples/client.pcap", left)
        archive.writestr("samples/server.pcapng", right)
        archive.writestr("THIRD_PARTY_NOTICES.txt", notices(meta["packages"]))
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    dest.with_suffix(".zip.sha256").write_text(
        f"{digest}  {dest.name}\n", encoding="ascii"
    )
    print(digest, dest)


if __name__ == "__main__":
    main()
