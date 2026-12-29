"""Time filtering oracle. All input bytes are generated locally, no live traffic."""

import collections
import json
import os
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_cli import EXE, TSHARK, classic, ng_packet, only, rows, section, tcp

SEC = 10**9
BASE = 1_700_000_000 * SEC
TCPDUMP = shutil.which("tcpdump")


def pcap(records, endian="<", nano=True, link=1):
    result = classic([], e=endian, nano=nano, link=link)
    for ts, data, wire in records:
        sec, frac = divmod(ts, SEC)
        if not nano:
            assert frac % 1000 == 0
            frac //= 1000
        result += struct.pack(endian + "IIII", sec, frac, len(data), wire) + data
    return result


def classic_records(path):
    """Independent full sequential scan of the capture produced by tcpdump."""
    with path.open("rb") as f:
        header = f.read(24)
        e, scale = {
            bytes.fromhex("d4c3b2a1"): ("<", 1000),
            bytes.fromhex("a1b2c3d4"): (">", 1000),
            bytes.fromhex("4d3cb2a1"): ("<", 1),
            bytes.fromhex("a1b23c4d"): (">", 1),
        }[header[:4]]
        link = struct.unpack_from(e + "I", header, 20)[0] & 65535
        while h := f.read(16):
            sec, frac, cap, wire = struct.unpack(e + "IIII", h)
            data = f.read(cap)
            assert len(data) == cap
            yield sec * SEC + frac * scale, link, data, wire


def exported(path):
    """Validate normalized PCAPNG independently including each data byte."""
    with path.open("rb") as f:
        ifaces = []
        sections = 0
        while header := f.read(8):
            kind, total = struct.unpack("<II", header)
            assert 12 <= total and total % 4 == 0
            body = f.read(total - 12)
            assert (
                len(body) == total - 12 and struct.unpack("<I", f.read(4))[0] == total
            )
            if kind == 0x0A0D0D0A:
                assert body[:8] == struct.pack("<IHH", 0x1A2B3C4D, 1, 0)
                sections += 1
                ifaces.clear()
            elif kind == 1:
                link, _, _ = struct.unpack_from("<HHI", body)
                offset = 0
                resol = 6
                pos = 8
                while pos < len(body):
                    code, length = struct.unpack_from("<HH", body, pos)
                    pos += 4
                    if code == 14:
                        offset = struct.unpack_from("<q", body, pos)[0]
                    if code == 9:
                        resol = body[pos]
                    pos += (length + 3) & ~3
                assert resol == 9
                ifaces.append((link, offset))
            else:
                assert kind == 6, kind
                iface, hi, lo, cap, wire = struct.unpack_from("<5I", body)
                link, offset = ifaces[iface]
                assert len(body) == 20 + ((cap + 3) & ~3)
                yield (hi << 32) + lo + offset * SEC, link, body[20 : 20 + cap], wire
        assert sections == 1


def ring_frames(start, count, segment=1000):
    """Exactly segment bytes per record with an independent serial number."""
    tail = tcp(1, b"x" * (segment - 70))
    for n in range(start, start + count):
        packet = tail[:-8] + struct.pack("!Q", n)
        yield (
            struct.pack(
                "<IIII",
                BASE // SEC + n // 1000,
                n % 1000 * 1000,
                len(packet),
                len(packet),
            )
            + packet
        )


@unittest.skipUnless(
    os.name == "posix" and not os.getenv("PCAPX_TEST_WINDOWS"), "Unix CLI"
)
class TimeCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.ring = self.base / "抓包 with spaces"
        self.ring.mkdir()
        self.cache = self.base / "cache"
        self.out = self.base / "fault.pcapng"

    def run_cmd(self, *args, fail=False, cache=True):
        cfg = ["--cache-dir", self.cache] if cache else ["--no-cache"]
        proc = subprocess.run(
            [EXE, "--json", *cfg, *map(str, args)],
            check=False,
            capture_output=True,
            text=True,
            cwd=self.base,
            timeout=60,
        )
        self.err = proc.stderr
        self.assertNotIn("panicked", self.err)
        if fail:
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
        else:
            self.assertEqual(proc.returncode, 0, self.err)
        return [json.loads(row) for row in proc.stdout.splitlines()]

    def test_empty_hole_order_and_candidates(self):
        f = self.ring / "slot.pcap0001"
        f.write_bytes(
            pcap([(n * SEC, b"hello", 5) for n in [10, 12, 11]], endian=">", nano=False)
        )
        (self.ring / "empty.cap").write_bytes(classic([]))
        (self.ring / "readme").write_text("skip")
        timeline = self.run_cmd("timeline", self.ring)
        summary = only(timeline, "time_summary")
        self.assertEqual(
            (summary["scanned"], summary["ignored"], summary["matches"]), (2, 1, 3)
        )
        self.assertEqual(rows(timeline, "time_file")[0]["backwards"], 1)
        self.assertEqual(rows(timeline, "time_file")[1]["status"], "EMPTY")
        hole = ["locate", self.ring, "--from", "11.1", "--to", "12"]
        ev = self.run_cmd(*hole, "--candidates")
        self.assertIsNone(only(ev, "time_file")["matches"])
        self.assertEqual(only(self.run_cmd(*hole), "time_summary")["selected_files"], 0)
        hit = only(
            self.run_cmd("locate", self.ring, "--from", "12", "--to", "13"), "time_file"
        )
        self.assertEqual(hit["matches"], 1)
        self.assertEqual(hit["selected"]["min_ns"], 12 * SEC)
        self.assertEqual(hit["span"]["max_ns"], 12 * SEC)
        self.run_cmd("slice", *hole[1:], "-o", self.out, fail=True)
        self.assertFalse(self.out.exists())

    def test_cache_replacement_same_inode_and_rename(self):
        f = self.ring / "test.pcap1"
        g = self.ring / "test.pcap0"

        def payload(t):
            return pcap([(BASE + t, b"x" * 321, 321)])

        f.write_bytes(payload(0))
        g.write_bytes(payload(1))
        args = [
            "locate",
            self.ring,
            "--at",
            str(BASE),
            "--before",
            "0",
            "--after",
            "1ns",
        ]
        self.assertEqual(only(self.run_cmd(*args), "time_summary")["scanned"], 2)
        self.assertEqual(only(self.run_cmd(*args), "time_summary")["reused"], 2)
        before = f.stat()
        f.write_bytes(payload(2))
        os.utime(f, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(f.stat().st_ino, before.st_ino)
        summary = only(self.run_cmd(*args), "time_summary")
        self.assertEqual(
            (summary["scanned"], summary["reused"], summary["matches"]), (1, 1, 0)
        )
        tmp = self.base / "other"
        tmp.write_bytes(payload(0))
        os.utime(tmp, ns=(before.st_atime_ns, before.st_mtime_ns))
        tmp.replace(f)
        self.assertEqual(only(self.run_cmd(*args), "time_summary")["matches"], 1)
        g.unlink()
        self.assertEqual(only(self.run_cmd(*args), "time_summary")["files"], 1)
        self.assertEqual(
            only(self.run_cmd(*args, "--rebuild"), "time_summary")["scanned"], 1
        )
        self.assertEqual(len(list(self.cache.iterdir())), 1)
        self.assertEqual(list(self.ring.iterdir()), [f])

    def test_recursive_no_sidecar_or_symlinks(self):
        d = self.ring / "sub"
        d.mkdir()
        f = d / "no-extension"
        f.write_bytes(pcap([(1, b"a", 1)]))
        (d / "point-to-parent").symlink_to(self.ring)
        (self.ring / "alias.pcap").symlink_to(f)
        os.mkfifo(d / "pipe")
        t = self.run_cmd("timeline", self.ring, cache=False)
        self.assertEqual(only(t, "time_summary")["files"], 0)
        t = self.run_cmd("timeline", "-r", self.ring, cache=False)
        self.assertEqual(only(t, "time_file")["path"], str(f))
        self.assertFalse(self.cache.exists())

    def test_invalid_clock_and_query(self):
        for params in [
            [],
            ["--from", "0"],
            ["--to", "0"],
            ["--from", "1", "--to", "1"],
            ["--at", "1", "--to", "2", "--from", "1"],
            ["--at", "1", "--before", "0", "--after", "0"],
            ["--from", "1", "--to", "3", "--after", "2s"],
            ["--at", "2026-02-30 12:00:00"],
            ["--at", "2026-12-25 00:00:60"],
            ["--at", "2026-12-25 00:00:00+24:00"],
            ["--at", "2026-12-25 00:00:00+01:00[Asia/Shanghai]"],
            ["--at", "1.0000000001"],
            ["--at", "1", "--tz", "+24:00"],
            ["--at", "9223372036854775807ns"],
            ["--at", "1", "--after", "1.5ns"],
            ["--at", "2024-11-03 01:30:00", "--tz", "America/New_York"],
            ["--at", "2024-03-10 02:30:00", "--tz", "America/New_York"],
        ]:
            with self.subTest(params=params):
                self.run_cmd("slice", self.ring, *params, "-o", self.out, fail=True)
        self.assertFalse(self.out.exists())
        self.assertFalse(self.cache.exists())

    def test_across_midnight_timezone_and_nano_bounds(self):
        t = 1704038400 * SEC  # 2024-01-01 midnight at UTC+08:00
        f = self.ring / "clock"
        f.write_bytes(pcap([(t + i, b"packet", 6) for i in [-2, -1, 0, 0, 1]]))
        for args in [
            ["--at", "2024-01-01 00:00:00", "--tz", "+08:00"],
            ["--at", "2023-12-31T16:00:00Z"],
            ["--at", "2024-01-01 00:00:00", "--tz", "Asia/Shanghai"],
            ["--at", str(t // 10**6)],
            ["--at", str(t // 1000)],
        ]:
            ev = self.run_cmd("locate", f, *args, "--before", "1ns", "--after", "1ns")
            self.assertEqual(only(ev, "time_file")["matches"], 3)
            self.assertEqual(only(ev, "time_window")["from_ns"], t - 1)
        w = only(self.run_cmd("locate", f, "--at", str(t)), "time_window")
        self.assertEqual((w["from_ns"], w["to_ns"]), (t - 30 * SEC, t + 30 * SEC))

    def test_partial_tail_missing_and_bad_input(self):
        d = self.ring / "tcp.pcap1"
        d.write_bytes(pcap([(BASE, b"record", 25), (BASE + 1, b"tail", 4)])[:-1])
        ng = self.ring / "data.pcapng"
        ng.write_bytes(
            section("<", [(1, 9, 0, 65535)])
            + ng_packet("<", b"spb", kind=3)
            + ng_packet("<", b"abc", ticks=BASE)
        )
        args = ["slice", self.ring, "--at", str(BASE), "-o", self.out]
        ev = self.run_cmd("timeline", self.ring)
        self.assertTrue(only(ev, "time_summary")["partial"])
        self.assertEqual(
            {r["status"] for r in rows(ev, "time_file")},
            {"INCOMPLETE_TAIL", "MISSING_TIME"},
        )
        self.run_cmd(*args, fail=True)
        self.assertFalse(self.out.exists())
        (self.ring / "lost.pcap0").write_bytes(b"???")
        self.run_cmd("locate", self.ring, "--at", str(BASE), fail=True)
        self.assertIn("lost.pcap0", self.err)
        ev = self.run_cmd(*args, "--allow-partial")
        result = only(ev, "time_summary")
        self.assertEqual(
            (result["partial"], result["errors"], result["matches"]), (True, 1, 2)
        )
        self.assertCountEqual(
            exported(self.out), [(BASE, 1, b"record", 25), (BASE, 1, b"abc", 3)]
        )
        self.assertEqual(list(self.base.glob(".pcapx-slice-*")), [])

    def test_cache_integrity_refuse_overwrite(self):
        f = self.ring / "valid"
        f.write_bytes(pcap([(BASE, b"a", 1)]))
        self.run_cmd("timeline", self.ring)
        cache = next(self.cache.iterdir())
        cache.write_bytes(cache.read_bytes()[:-1])
        self.run_cmd("timeline", self.ring, fail=True)
        self.assertIn("checksum", self.err)
        self.run_cmd("timeline", self.ring, "--rebuild")
        cache.write_text("user-owned")
        self.run_cmd("timeline", self.ring, "--rebuild", fail=True)
        self.assertEqual(cache.read_text(), "user-owned")
        self.out.write_bytes(b"preserve")
        self.run_cmd(
            "slice", f, "--at", str(BASE), "-o", self.out, cache=False, fail=True
        )
        self.assertEqual(self.out.read_bytes(), b"preserve")

    def test_multi_interface_section_skip_and_negative(self):
        data = section("<", [(1, 9, -1, 65535), (113, 0x8A, 0, 65535)])
        data += ng_packet("<", b"negative", ticks=1)
        data += ng_packet("<", tcp(1, link=113), iface=1, ticks=512)
        data += section(">", [(276, 6, 4, 65535)]) + ng_packet(
            ">", b"middle", ticks=1, kind=2
        )
        data += section("<", [(1, 9, 0, 65535)]) + ng_packet("<", b"tail", ticks=5)
        f = self.ring / "ng"
        f.write_bytes(data)
        ev = self.run_cmd(
            "slice", f, "--at", "0", "--before", "1s", "--after", "1s", "-o", self.out
        )
        self.assertGreater(only(ev, "time_summary")["skipped_block_bytes"], 0)
        self.assertEqual(
            list(exported(self.out)),
            [
                (-SEC + 1, 1, b"negative", 8),
                (SEC // 2, 113, tcp(1, link=113), len(tcp(1, link=113))),
                (5, 1, b"tail", 4),
            ],
        )
        out2 = self.base / "other.pcapng"
        self.run_cmd(
            "slice", f, "--at", "4", "--before", "1ms", "--after", "1ms", "-o", out2
        )
        self.assertEqual(list(exported(out2)), [(4 * SEC + 1000, 276, b"middle", 6)])

    def test_disordered_block_index_non_tcp_and_short_capture(self):
        f = self.ring / "big.pcap"
        records = []
        for i in range(4200):
            # Four non-contiguous matches including a repeated packet.
            ns = BASE if i in [50, 3301, 3302, 3788] else BASE + SEC
            records.append((ns, bytes([i % 250]) * 1301, 1400))
        f.write_bytes(pcap(records, ">", link=113))
        ev = self.run_cmd(
            "slice", f, "--from", str(BASE), "--to", str(BASE + 1), "-o", self.out
        )
        self.assertGreater(only(ev, "time_summary")["skipped_block_bytes"], 2 << 20)
        self.assertEqual(only(ev, "time_file")["shortened"], len(records))
        self.assertEqual(
            list(exported(self.out)),
            [(ns, 113, data, wire) for ns, data, wire in records if ns == BASE],
        )

    def test_randomized_windows_vs_full_scan(self):
        rng = random.Random(8853)
        frames = {}
        for i in range(13):
            name = f"ring.pcap{(i + 8) % 13:02d}"
            link = [1, 113, 276][i % 3]
            data = [
                (
                    BASE + 1000 * (rng.randint(0, 50) + 32 * i),
                    rng.randbytes(rng.randint(0, 128)),
                    171,
                )
                for _ in range(113)
            ]
            (self.ring / name).write_bytes(
                pcap(data, "<>"[i % 2], nano=i % 4 < 2, link=link)
            )
            frames[name] = [(t, link, b, w) for t, b, w in data]
        for i in range(36):
            start = BASE + rng.randint(-1000, 480000)
            end = start + rng.randint(1, 130000)
            expected = {
                name: [x for x in items if start <= x[0] < end]
                for name, items in frames.items()
            }
            args = [self.ring, "--from", str(start), "--to", str(end)]
            ev = self.run_cmd("locate", *args)
            self.assertEqual(
                {Path(r["path"]).name: r["matches"] for r in rows(ev, "time_file")},
                {name: len(items) for name, items in expected.items() if items},
            )
            if any(expected.values()):
                out = self.base / f"slice{i}.pcapng"
                self.run_cmd("slice", *args, "-o", out)
                self.assertEqual(
                    collections.Counter(exported(out)),
                    collections.Counter(
                        x for group in expected.values() for x in group
                    ),
                )

    def test_truncated_packets_readable_prefix_and_rescan(self):
        path = self.ring / "ring.pcap3"
        data = pcap([(BASE, b"one", 3), (BASE + 1, b"two", 3)])
        path.write_bytes(data[:-2])
        args = ["locate", self.ring, "--from", str(BASE), "--to", str(BASE + 2)]
        initial = only(self.run_cmd(*args), "time_summary")
        self.assertTrue(initial["partial"])
        self.assertEqual(initial["matches"], 1)
        with path.open("ab") as file:
            file.write(data[-2:])
        final = only(self.run_cmd(*args), "time_summary")
        self.assertFalse(final["partial"])
        self.assertEqual((final["matches"], final["scanned"]), (2, 1))
        self.assertEqual(final["duration_ns"], 1)

    def test_mixed_folder_and_cross_slot_stream(self):
        left = self.ring / "ring.pcap4"
        right = self.ring / "ring.pcap0"
        a = tcp(100, b"first")
        b = tcp(105, b"second")
        ack = tcp(500, flags=16, rev=True)
        left.write_bytes(pcap([(BASE - 1, a, len(a))]))
        right.write_bytes(
            section(">", [(1, 9, 0, 65535)])
            + ng_packet(">", b, ticks=BASE)
            + ng_packet(">", ack, ticks=BASE + 1)
        )
        before = {p: p.read_bytes() for p in self.ring.iterdir()}
        result = self.run_cmd(
            "slice",
            self.ring,
            "--at",
            str(BASE),
            "--before",
            "1ns",
            "--after",
            "2ns",
            "-o",
            self.out,
        )
        summary = only(result, "time_summary")
        self.assertEqual(summary["output_bytes"], self.out.stat().st_size)
        self.assertEqual(summary["matches"], 3)
        self.assertFalse(summary["outside_observed"])
        self.assertEqual(
            list(exported(self.out)),
            [
                (BASE - 1, 1, a, len(a)),
                (BASE, 1, b, len(b)),
                (BASE + 1, 1, ack, len(ack)),
            ],
        )
        hit = only(
            self.run_cmd("search", self.out, "--text", "firstsecond", cache=False),
            "hit",
        )
        self.assertEqual([r["frame"] for r in hit["sources"]], [1, 2])
        self.assertEqual({p: p.read_bytes() for p in self.ring.iterdir()}, before)

    @unittest.skipIf(
        getattr(os, "geteuid", lambda: 0)() == 0, "needs an unprivileged account"
    )
    def test_unreadable_and_read_only(self):
        path = self.ring / "slot.pcap1"
        path.write_bytes(pcap([(BASE, b"payload", 7)]))
        path.chmod(0)
        try:
            self.run_cmd("timeline", self.ring, fail=True)
            self.assertIn("slot.pcap1", self.err)
            diagnostic = only(
                self.run_cmd("timeline", self.ring, "--allow-partial"), "time_summary"
            )
            self.assertEqual((diagnostic["partial"], diagnostic["errors"]), (True, 1))
            path.chmod(0o400)
            self.ring.chmod(0o500)
            self.run_cmd("slice", self.ring, "--at", str(BASE), "-o", self.out)
            self.assertEqual(list(exported(self.out)), [(BASE, 1, b"payload", 7)])
        finally:
            self.ring.chmod(0o700)
            path.chmod(0o600)

    def test_empty_window_and_broken_ng(self):
        f = self.ring / "test.pcapng"
        clean = section("<", [(1, 9, 0, 65535)]) + ng_packet("<", tcp(1), ticks=BASE)
        f.write_bytes(clean[:-1] + b"\x01")
        self.run_cmd("slice", self.ring, "--at", str(BASE), "-o", self.out, fail=True)
        self.assertIn("trailer mismatch", self.err)
        self.assertFalse(self.out.exists())
        f.write_bytes(clean)
        self.run_cmd(
            "slice",
            self.ring,
            "--from",
            str(BASE + 10),
            "--to",
            str(BASE + 11),
            "-o",
            self.out,
            fail=True,
        )
        self.assertIn("no packets", self.err)
        self.assertEqual(list(self.base.glob(".pcapx-slice-*")), [])

    @unittest.skipUnless(TCPDUMP, "requires tcpdump")
    def test_real_tcpdump_ten_turns(self):
        raw = self.base / "source.pcap"
        with raw.open("wb") as f:
            f.write(classic([]))
            f.writelines(ring_frames(0, 51800))
        subprocess.run(
            [
                TCPDUMP,
                "-n",
                "-r",
                raw,
                "-C",
                "1",
                "-W",
                "5",
                "-w",
                self.ring / "test.pcap",
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
        observed = {p.name: list(classic_records(p)) for p in self.ring.iterdir()}
        timeline = self.run_cmd("timeline", self.ring)
        names = [Path(r["path"]).name for r in rows(timeline, "time_file")]
        self.assertEqual(names, ["test.pcap" + c for c in "23401"])
        self.assertEqual(only(timeline, "time_summary")["matches"], 4800)
        t = BASE + 50 * SEC
        args = [self.ring, "--at", str(t), "--before", "100ms", "--after", "100ms"]
        loc = self.run_cmd("locate", *args)
        self.assertEqual(only(loc, "time_summary")["reused"], 5)
        self.assertEqual(
            [(Path(r["path"]).name, r["matches"]) for r in rows(loc, "time_file")],
            [("test.pcap4", 100), ("test.pcap0", 100)],
        )
        self.run_cmd("slice", *args, "-o", self.out)
        expected = [
            rec
            for n in names
            for rec in observed[n]
            if t - SEC // 10 <= rec[0] < t + SEC // 10
        ]
        self.assertEqual(len(expected), 200)
        self.assertEqual(list(exported(self.out)), expected)
        ev = self.run_cmd(
            "locate", self.ring, "--from", str(BASE), "--to", str(BASE + SEC)
        )
        self.assertEqual(only(ev, "time_summary")["matches"], 0)
        self.assertIn("outside observed", self.err)
        info = self.run_cmd("info", self.out, cache=False)
        self.assertEqual(only(info, "capture")["stats"]["tcp"], 200)

    @unittest.skipUnless(Path(TSHARK).exists(), "requires TShark")
    def test_tshark_slice_readback(self):
        f = self.ring / "bigendian"
        data = [
            (BASE + ts, tcp(i, b"word"), 80) for i, ts in enumerate([1, 2, 2, 3, 4])
        ]
        f.write_bytes(pcap(data, ">"))
        self.run_cmd(
            "slice", f, "--from", str(BASE + 2), "--to", str(BASE + 4), "-o", self.out
        )
        result = subprocess.run(
            [
                TSHARK,
                "-n",
                "-r",
                self.out,
                "-T",
                "fields",
                "-e",
                "frame.time_epoch",
                "-e",
                "frame.len",
                "-e",
                "frame.cap_len",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(
            result.stdout.splitlines(),
            [f"1700000000.{n:09d}\t80\t58" for n in [2, 2, 3]],
        )


if __name__ == "__main__":
    unittest.main()
