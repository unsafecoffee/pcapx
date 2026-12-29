"""Reproducible Linux time-index benchmark using synthetic PCAP files only."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from test_cli import classic, only, rows, tcp
from test_time import BASE, SEC, TCPDUMP, classic_records, exported, pcap, ring_frames


def report(**data):
    print(json.dumps(data, sort_keys=True), flush=True)


class Trial:
    def __init__(self, binary, root, runs):
        self.binary = binary
        self.root = root
        self.cache = root / "cache"
        self.dest = root / "output.pcapng"
        self.runs = runs
        self.samples = {}
        self.sample = None
        self.memory_log = root / "memory.txt"

    def command(self, label, *args):
        """Measure wall time including exec, collection and verification of file metadata."""
        with (
            tempfile.TemporaryFile(dir=self.root) as out,
            tempfile.TemporaryFile(dir=self.root) as err,
        ):
            # Start a small, independent parent so forked Python's peak RSS
            # does not dominate the executable's own high water mark.
            cmd = [
                "/usr/bin/time",
                "-f",
                "%M",
                "-o",
                self.memory_log,
                self.binary,
                "--json",
                "--cache-dir",
                self.cache,
                *args,
            ]
            start = time.perf_counter_ns()
            p = subprocess.run(cmd, stdout=out, stderr=err, check=False)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            err.seek(0)
            if p.returncode:
                raise RuntimeError(f"{cmd} failed with {p.returncode}: {err.read()!r}")
            out.seek(0)
            events = [json.loads(row) for row in out]
            summary = only(events, "time_summary")
            assert not summary["partial"] and not summary["errors"], summary
            if label:
                self.samples.setdefault(label, []).append(
                    (
                        round(elapsed, 3),
                        int(self.memory_log.read_text().strip()),
                        summary,
                    )
                )
            return summary, rows(events, "time_file")

    def results(self):
        for label, serial in self.samples.items():
            ms = [s[0] for s in serial]
            last = serial[-1][2]
            report(
                case=label,
                runs=len(ms),
                ms=ms,
                median_ms=statistics.median(ms),
                peak_kib=max(s[1] for s in serial),
                scanned=last["scanned"],
                reused=last["reused"],
                matches=last["matches"],
                selected_files=last["selected_files"],
                bytes=last["bytes"],
                skipped_block_bytes=last["skipped_block_bytes"],
            )
        self.samples.clear()

    def cache_size(self):
        return sum(f.stat().st_size for f in self.cache.glob("*.pxi"))

    def disk_scan(self, ring, label, query):
        """Discard page cache only for our newly generated files, never system-wide."""
        for path in ring.iterdir():
            with path.open("rb") as f:
                os.fsync(f.fileno())
                os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        return self.command(label, "locate", ring, *query, "--rebuild")

    def small_files(self, count):
        ring = self.root / f"small-{count}"
        ring.mkdir()
        data = tcp(123, b"x" * 930)
        t0 = time.monotonic()
        for i in range(count):
            s = BASE + i * SEC
            (ring / f"t.pcap{i:06d}").write_bytes(
                pcap([(s + j * 1_000_000, data, len(data)) for j in range(4)])
            )
        report(
            dataset="small", files=count, generated_s=round(time.monotonic() - t0, 3)
        )
        args = [
            "locate",
            ring,
            "--at",
            str(BASE + count // 2 * SEC),
            "--before",
            "1ms",
            "--after",
            "2ms",
        ]
        size = self.cache_size()
        label = f"files_{count}"
        info, _ = self.command(label + "_build", *args)
        assert info["scanned"] == count and info["matches"] == 2, info
        report(dataset=label, index_bytes=self.cache_size() - size)
        for _ in range(self.runs):
            info, _ = self.command(label + "_candidates", *args, "--candidates")
            assert info["reused"] == count and info["selected_files"] == 1, info
            info, _ = self.command(label + "_exact", *args)
            assert info["reused"] == count and info["matches"] == 2, info
        (ring / f"t.pcap{count // 2:06d}").write_bytes(
            pcap([(BASE + j * 1_000_000, data, len(data)) for j in range(4)])
        )
        info, _ = self.command(label + "_update_one", *args)
        assert (
            info["reused"] == count - 1
            and info["scanned"] == 1
            and info["matches"] == 0
        ), info
        self.results()
        shutil.rmtree(ring)

    def rolling(self, turns):
        ring = self.root / "rolling"
        ring.mkdir()
        total = 0
        checked = 0
        wraps = 0
        with subprocess.Popen(
            [
                TCPDUMP,
                "-n",
                "-U",
                "-r",
                "-",
                "-C",
                "1",
                "-W",
                "5",
                "-w",
                ring / "slot.pcap",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        ) as p:
            p.stdin.write(classic([]))
            for i in range(5 + 5 * turns):
                p.stdin.writelines(ring_frames(1000 * i, 1000))
                p.stdin.flush()
                slot = ring / f"slot.pcap{i % 5}"
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if slot.exists() and slot.stat().st_size == 1_000_024:
                        with slot.open("rb") as f:
                            f.seek(-8, os.SEEK_END)
                            if f.read() == struct.pack("!Q", 1000 * (i + 1) - 1):
                                break
                    time.sleep(0.001)
                else:
                    raise TimeoutError(f"tcpdump did not flush {slot} in turn {i}")
                if i < 4:
                    continue
                if i == 4:
                    self.command(None, "timeline", ring)
                    continue
                t = BASE + i * SEC
                args = [ring, "--at", str(t), "--before", "100ms", "--after", "100ms"]
                info, hits = self.command("turn_update_locate", "locate", *args)
                assert (info["scanned"], info["reused"], info["matches"]) == (
                    1,
                    4,
                    200,
                ), info
                observed = {
                    path.name: [
                        r
                        for r in classic_records(path)
                        if t - SEC // 10 <= r[0] < t + SEC // 10
                    ]
                    for path in ring.iterdir()
                }
                expected = {
                    n: len(records) for n, records in observed.items() if records
                }
                assert {Path(h["path"]).name: h["matches"] for h in hits} == expected
                expect = sorted(x for values in observed.values() for x in values)
                info, _ = self.command("turn_slice", "slice", *args, "-o", self.dest)
                assert list(exported(self.dest)) == expect
                self.dest.unlink()
                gone, _ = self.command(
                    "turn_expired",
                    "locate",
                    ring,
                    "--from",
                    str(t - 5 * SEC),
                    "--to",
                    str(t - 4 * SEC),
                )
                assert gone["matches"] == 0 and info["reused"] == 5
                total += len(expect)
                checked += 1
                wraps += int(i % 5 == 0)
            p.stdin.close()
            p.wait(timeout=30)
            assert p.returncode == 0, p.stderr.read()
        report(
            dataset="rolling",
            rewrites=checked,
            wraps_4_to_0=wraps,
            full_scan_frames=checked * 5000,
            verified_frames=total,
        )
        self.results()

    def large_ring(self, mb):
        ring = self.root / "large-ring"
        ring.mkdir()
        slot = mb * 1000
        frames = slot * 6 + slot * 4 // 5
        with subprocess.Popen(
            [TCPDUMP, "-n", "-r", "-", "-C", str(mb), "-W", "5", "-w", ring / "r.pcap"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        ) as p:
            p.stdin.write(classic([]))
            p.stdin.writelines(ring_frames(0, frames))
            p.stdin.close()
            p.wait(timeout=60)
            assert p.returncode == 0, p.stderr.read()
        center = BASE + 5 * mb * SEC
        query = ["--at", str(center), "--before", "1s", "--after", "1s"]
        size = self.cache_size()
        info, hits = self.disk_scan(ring, "ring_rebuild_after_fadvise", query)
        assert info["matches"] == 2000 and [Path(h["path"]).name for h in hits] == [
            "r.pcap4",
            "r.pcap0",
        ], info
        report(
            dataset="ring",
            slot_mb=mb,
            source_frames=frames,
            remaining_frames=frames - 2 * slot,
            index_bytes=self.cache_size() - size,
        )
        for i in range(self.runs):
            info, _ = self.command("ring_rebuild", "locate", ring, *query, "--rebuild")
            assert info["scanned"] == 5 and info["matches"] == 2000
            info, _ = self.command(
                "ring_candidates", "locate", ring, *query, "--candidates"
            )
            assert info["selected_files"] == 2
            info, _ = self.command("ring_exact", "locate", ring, *query)
            assert info["reused"] == 5 and info["matches"] == 2000
            info, _ = self.command("ring_slice", "slice", ring, *query, "-o", self.dest)
            assert info["matches"] == 2000
            data = list(exported(self.dest))
            assert len(data) == 2000
            for n, (ts, link, packet, wire) in enumerate(data, 5 * slot - 1000):
                assert (
                    ts == BASE + n * 1_000_000
                    and link == 1
                    and wire == 984
                    and packet[-8:] == struct.pack("!Q", n)
                )
            if self.sample and i == 0:
                with self.sample.open("xb") as fp:
                    fp.write(self.dest.read_bytes())
            self.dest.unlink()
            if mb >= 40:
                info, _ = self.command(
                    "ring_slice_default_60s",
                    "slice",
                    ring,
                    "--at",
                    str(center),
                    "-o",
                    self.dest,
                )
                assert info["matches"] == 60_000
                assert sum(1 for _ in exported(self.dest)) == 60_000
                self.dest.unlink()
        self.results()

    def sparse(self, gib):
        # Exercise large offsets and memory use without requiring 100 GiB of free disk.
        ring = self.root / "sparse"
        ring.mkdir()
        stride = 1 << 18
        cap = stride - 16
        n = 0
        for g in range(0, gib, 5):
            logical = min(5, gib - g) * (1 << 30)
            with (ring / f"part-{g}.pcap").open("wb") as f:
                f.write(struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, cap, 1))
                for _ in range(logical // stride):
                    f.write(struct.pack("<IIIIQ", BASE // SEC + n, 0, cap, cap, n))
                    f.seek(stride - 24, os.SEEK_CUR)
                    n += 1
                f.truncate()
        report(
            dataset="sparse",
            logical_gib=gib,
            frames=n,
            allocated_bytes=sum(p.stat().st_blocks * 512 for p in ring.iterdir()),
        )
        args = ["--at", str(BASE + (n - 3) * SEC), "--before", "0", "--after", "1s"]
        info, _ = self.command("sparse_build", "locate", ring, *args)
        assert (
            info["matches"] == 1 and info["observed"]["max_ns"] == BASE + (n - 1) * SEC
        ), info
        for _ in range(self.runs):
            info, _ = self.command(
                "sparse_slice", "slice", ring, *args, "-o", self.dest
            )
            rec = list(exported(self.dest))
            assert len(rec) == 1 and rec[0][2][:8] == struct.pack("<Q", n - 3)
            self.dest.unlink()
        self.results()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", default=os.environ.get("PCAPX", "./pcapx"), type=Path)
    p.add_argument("--work-dir", type=Path)
    p.add_argument("--runs", type=int, default=5)
    p.add_argument("--files", type=int, nargs="*", default=[10000])
    p.add_argument("--turns", type=int, default=10)
    p.add_argument("--ring-mb", type=int, default=100)
    p.add_argument("--sparse-gib", type=int, default=0)
    p.add_argument(
        "--sample",
        type=Path,
        help="Save the first two-second slice for Wireshark verification",
    )
    a = p.parse_args()
    if not sys.platform.startswith("linux") or not TCPDUMP:
        p.error("Linux and tcpdump required; only offline test traffic is generated")
    if (
        a.runs < 1
        or min(a.turns, a.ring_mb, a.sparse_gib) < 0
        or any(n < 2 for n in a.files)
    ):
        p.error("invalid benchmark size")
    if not __debug__:
        p.error("run without -O to enable verification")
    exe = a.exe.resolve(strict=True)
    report(
        uname=platform.uname()._asdict(),
        sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
        version=subprocess.check_output([exe, "--version"], text=True).strip(),
        tcpdump=subprocess.check_output([TCPDUMP, "--version"], text=True).splitlines()[
            0
        ],
    )
    with tempfile.TemporaryDirectory(dir=a.work_dir) as temp:
        t = Trial(exe, Path(temp), a.runs)
        t.sample = a.sample
        if a.turns:
            t.rolling(a.turns)
        if a.ring_mb:
            t.large_ring(a.ring_mb)
        for count in a.files:
            t.small_files(count)
        if a.sparse_gib:
            t.sparse(a.sparse_gib)


if __name__ == "__main__":
    main()
