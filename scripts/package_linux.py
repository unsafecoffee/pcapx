"""Build a self-contained static Linux release and a separate source archive."""

import datetime
import gzip
import hashlib
import io
import json
import struct
import subprocess
import tarfile
from pathlib import Path

from package_windows import notices, samples

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
TARGET = "x86_64-unknown-linux-musl"


def rotation_demo():
    """Split the existing checksummed TCP demo across the 4 -> 0 boundary."""
    client, _ = samples()
    slots = {i: bytearray(client[:24]) for i in range(5)}
    tz = datetime.timezone(datetime.timedelta(hours=8))
    center = int(datetime.datetime(2026, 12, 25, 14, 32, 50, tzinfo=tz).timestamp())
    pos = 24
    for i, ms in [(2, -3000), (2, -2500), (3, -1500), (4, -100), (0, 0), (1, 1000)]:
        sec, usec = divmod(center * 1000000 + ms * 1000, 1000000)
        _, _, cap, wire = struct.unpack_from("<4I", client, pos)
        slots[i] += (
            struct.pack("<4I", sec, usec, cap, wire) + client[pos + 16 : pos + 16 + cap]
        )
        pos += 16 + cap
    if pos != len(client):
        raise ValueError("unexpected sample length")
    return {f"samples/rotate/test.pcap{i}": bytes(data) for i, data in slots.items()}


def diagnostic_demo():
    """Right clock is 3 ms ahead. Delays are 400 us out and 600 us back."""
    left, right = map(bytearray, samples())
    base = 1798180370
    times = [0, 10_000, 20_000, 30_000, 30_100, 50_000]
    # Right data frame 4 also contains bytes from left frame 5.
    deltas = [3400, 2400, 3400, 3500, 3400, 2400]
    pos = 24
    for usec in times:
        struct.pack_into("<II", left, pos, base, usec)
        pos += 16 + struct.unpack_from("<I", left, pos + 8)[0]
    pos = i = 0
    while pos < len(right):
        kind, length = struct.unpack_from("<II", right, pos)
        if kind == 6:
            ticks = base * 1_000_000 + times[i] + deltas[i]
            struct.pack_into("<II", right, pos + 12, ticks >> 32, ticks & 0xFFFFFFFF)
            i += 1
        pos += length
    if i != len(times):
        raise ValueError("unexpected clock sample")
    log = (
        "2026-12-25 14:32:49.900+08:00 event A\n"
        "2026-12-25T06:32:50Z event B\n"
        "2026-12-25 14:33:00.000+08:00 event C\n"
    )
    return {
        "samples/pair/client.pcap": bytes(left),
        "samples/pair/server.pcapng": bytes(right),
        "samples/events.log": log.encode("utf-8"),
    }


def archive(name, items):
    dest = DIST / f"{name}.tar.gz"
    with (
        dest.open("wb") as raw,
        gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as zipped,
        tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar,
    ):
        for path, data in sorted(items.items()):
            entry = tarfile.TarInfo(f"{name}/{path}")
            entry.size = len(data)
            entry.mode = 0o755 if path == "pcapx" else 0o644
            tar.addfile(entry, io.BytesIO(data))
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    dest.with_suffix(".gz.sha256").write_text(
        f"{digest}  {dest.name}\n", encoding="ascii"
    )
    print(digest, dest)


def main():
    meta = json.loads(
        subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--features",
                "blake3/pure",
                "--filter-platform",
                TARGET,
            ],
            cwd=ROOT,
        )
    )
    version = next(p["version"] for p in meta["packages"] if p["name"] == "pcapx")
    base = f"pcapx-{version}"
    binary = (
        Path(meta["target_directory"]) / TARGET / "release" / "pcapx"
    ).read_bytes()
    if (
        binary[:6] != b"\x7fELF\x02\x01"
        or struct.unpack_from("<H", binary, 18)[0] != 62
    ):
        raise ValueError("expected x86-64 ELF")
    phoff = struct.unpack_from("<Q", binary, 32)[0]
    size, count = struct.unpack_from("<HH", binary, 54)
    if any(
        struct.unpack_from("<I", binary, phoff + i * size)[0] == 3 for i in range(count)
    ):
        raise ValueError("expected a static executable without PT_INTERP")
    DIST.mkdir(exist_ok=True)
    docs = [
        "LICENSE",
        "README.md",
        "LINUX.md",
        "ROADMAP.md",
        "VALIDATION-LINUX.md",
        "BENCHMARK.md",
        "BENCHMARK-LINUX.md",
        "WINDOWS.txt",
    ]
    tests = [
        "scripts/bench_time.py",
        "scripts/bench_workflows.py",
        "scripts/bench_capture.py",
        "tests/test_time.py",
        "tests/test_cli.py",
        "tests/test_rotation.py",
        "tests/test_workflows.py",
    ]
    common = {name: (ROOT / name).read_bytes() for name in docs + tests}
    common["THIRD_PARTY_NOTICES.txt"] = notices(meta["packages"]).encode()
    common.update(rotation_demo())
    common.update(diagnostic_demo())
    archive(f"{base}-linux-x86_64", {**common, "pcapx": binary})
    source = [
        ".gitignore",
        "Cargo.toml",
        "Cargo.lock",
        "tests/cli.rs",
        "scripts/package_linux.py",
        "scripts/package_windows.py",
    ]
    source.extend(str(p.relative_to(ROOT)) for p in (ROOT / "src").rglob("*.rs"))
    archive(
        f"{base}-source",
        {**common, **{name: (ROOT / name).read_bytes() for name in source}},
    )


if __name__ == "__main__":
    main()
