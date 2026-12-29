"""Linux PCAPX end-to-end workloads, using generated files and no interfaces."""

import argparse
import hashlib
import json
import os
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from test_cli import MARKER, classic, only, tcp
from test_time import BASE, SEC, exported, pcap

MS = SEC // 1000


def report(**values):
    print(json.dumps(values, sort_keys=True), flush=True)


def payload(index):
    data = b"p" * 930
    if index == -1:
        data = data[:-2] + MARKER[:2]
    if index == 0:
        data = MARKER[2:] + data[2:]
    return tcp((1 << 32) + index * 930, data)


def make_captures(root, slot):
    ring = root / "stream"
    ring.mkdir()
    names = []
    for n in range(5):
        path = ring / f"test.pcap{(2 + n) % 5}"
        names.append(path)
        with path.open("wb") as out:
            out.write(classic([], nano=True))
            for i in range((n - 3) * slot, (n - 2) * slot):
                data = payload(i)
                sec, ns = divmod(BASE + i * MS, SEC)
                out.write(struct.pack("<4I", sec, ns, len(data), len(data)))
                out.write(data)
    report(
        dataset="five_slots",
        files=5,
        frames=slot * 5,
        bytes=sum(p.stat().st_size for p in names),
        tcp_bytes=slot * 5 * 930,
        boundary="test.pcap4 -> test.pcap0; SEQ wraps at boundary",
    )
    return ring


def readback(path, start, end):
    count = 0
    for n, (ts, link, data, wire) in enumerate(exported(path), start):
        assert (
            ts == BASE + n * MS
            and link == 1
            and data == payload(n)
            and wire == len(data)
        )
        count += 1
    assert count == end - start, (start, end, count)


class Trial:
    def __init__(self, exe, root, runs):
        self.exe = exe
        self.root = root
        self.runs = runs
        self.cache = root / "cache"

    def time(self, args, kind):
        rss = self.root / "rss"
        cmd = [
            "/usr/bin/time",
            "-f",
            "%M",
            "-o",
            rss,
            self.exe,
            "--cache-dir",
            self.cache,
            "--json",
            *args,
        ]
        t = time.monotonic_ns()
        proc = subprocess.run(
            cmd, check=True, capture_output=True, text=True, timeout=180
        )
        elapsed = (time.monotonic_ns() - t) / 1_000_000
        rows = [json.loads(line) for line in proc.stdout.splitlines()]
        row = only(rows, kind)
        assert not row.get("partial") and not row.get("errors"), row
        return row, rows, round(elapsed, 3), int(rss.read_text())

    def measure(self, label, args, kind, expected, verify=None):
        ms = []
        peak = 0
        for n in range(self.runs):
            row, events, duration, rss = self.time(
                args(n) if callable(args) else args, kind
            )
            for k, v in expected.items():
                assert row[k] == v, (k, v, row)
            if verify is not None:
                verify(row, events)
            ms.append(duration)
            peak = max(peak, rss)
        report(
            case=label,
            ms=ms,
            median_ms=statistics.median(ms),
            peak_kib=peak,
            expected=expected,
        )

    def ring(self, mb):
        slot = mb * 1000
        ring = make_captures(self.root, slot)
        self.time(["timeline", ring], "time_summary")
        query = ["--at", str(BASE), "--before", "500us", "--after", "500us"]
        key = ["--id", "0x12345678"]
        for raw in [True, False]:
            args = ["search", ring, "--sort-mib", "4", *key, "--count"]
            if raw:
                args.append("--raw")
            self.measure(
                "full_raw" if raw else "full_reassembled",
                args,
                "search_summary",
                {"matches": int(not raw)},
            )

        def verify_hit(_, events):
            hit = only(events, "hit")
            assert hit["context_bytes"] == 2
            parts = hit["sources"]
            assert [(Path(p["path"]).name[-1], p["frame"]) for p in parts] == [
                ("4", slot),
                ("0", 1),
            ]
            actual = b""
            for p in parts:
                with open(p["path"], "rb") as data:
                    data.seek(p["offset"])
                    actual += data.read(p["bytes"])
            assert actual == MARKER

        self.measure(
            "timed_diagnose",
            ["diagnose", ring, *query, *key],
            "search_summary",
            {"matches": 1, "gaps": 0, "repeat_bytes": 0, "conflict_bytes": 0},
            verify_hit,
        )
        self.measure(
            "tcp_context",
            lambda i: [
                "slice",
                ring,
                *query,
                "--tcp-context",
                "-o",
                self.root / f"context-{i}.pcapng",
            ],
            "time_summary",
            {
                "matches": 1,
                "context_before": 5000,
                "context_after": 5000,
                "exported": 10001,
                "gaps": 0,
            },
            lambda row, _: readback(Path(row["output"]), -5000, 5001),
        )
        self.measure(
            "preserve_2s",
            lambda i: [
                "preserve",
                ring,
                "--at",
                str(BASE),
                "--before",
                "1s",
                "--after",
                "1s",
                "-o",
                self.root / f"rescue-{i}",
            ],
            "preserve_summary",
            {"matches": 2000, "rotations": 0, "sweeps": 1, "published": True},
            lambda row, _: readback(Path(row["output"]), -1000, 1000),
        )

    def batch(self, files):
        root = self.root / "small"
        root.mkdir()
        data = tcp(999, b"x" * 930)
        for i in range(files):
            (root / f"t.pcap{i:06d}").write_bytes(
                pcap([(BASE + i * SEC + j * MS, data, len(data)) for j in range(4)])
            )
        log = self.root / "events.log"
        centers = [BASE + i * SEC for i in range(1, files, files // 100)][:100]
        log.write_text("\n".join(str(t) for t in centers))
        args = ["batch", root, "--log", log, "--before", "1ms", "--after", "2ms"]
        first, _, ms, _ = self.time(args, "batch_summary")
        assert first["scanned"] == files and first["matches"] == 2 * len(centers)
        report(dataset="batch", log_lines=len(centers), files=files, first_ms=ms)
        self.measure(
            "batch_100",
            args,
            "batch_summary",
            {
                "events": len(centers),
                "windows": len(centers),
                "matches": 2 * len(centers),
                "reused": files,
            },
        )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, default=os.environ.get("PCAPX", "./pcapx"))
    p.add_argument("--work-dir", type=Path)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--slot-mb", type=int, default=20)
    p.add_argument("--files", type=int, default=10000)
    a = p.parse_args()
    if not sys.platform.startswith("linux") or not __debug__:
        p.error("Linux and Python without -O required")
    if (
        a.runs < 1
        or (a.slot_mb and not 6 <= a.slot_mb <= 500)
        or (a.files and a.files < 200)
    ):
        p.error("invalid dataset size, use 0 to skip a workload")
    exe = a.exe.resolve(strict=True)
    report(
        platform=platform.platform(),
        sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
    )
    with tempfile.TemporaryDirectory(dir=a.work_dir) as temp:
        trial = Trial(exe, Path(temp), a.runs)
        if a.slot_mb:
            trial.ring(a.slot_mb)
        if a.files:
            trial.batch(a.files)


if __name__ == "__main__":
    main()
