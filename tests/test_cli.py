"""End-to-end regression tests with generated, offline-only captures (Python 3.9+)."""

import json
import os
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EXE = "pcapx.exe" if os.name == "nt" else "pcapx"
EXE = Path(os.getenv("PCAPX", ROOT / "target/debug" / DEFAULT_EXE)).resolve()
TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"
WRAP = 1 << 32
MARKER = bytes.fromhex("12345678")


def tcp(
    seq,
    data=b"",
    flags=24,
    rev=False,
    ack=0,
    port=2000,
    ip6=False,
    vlan=False,
    extra=0,
    frag=0,
    link=1,
    tcp_options=b"",
    ip_options=b"",
):
    src, dst = (0x0A000001, 0x0A000002)
    ports = port, 2049
    if rev:
        src, dst = dst, src
        ports = ports[::-1]
    t = (
        struct.pack(
            "!HHIIBBHHH",
            *ports,
            seq % WRAP,
            ack % WRAP,
            (20 + len(tcp_options)) * 4,
            flags,
            32767,
            0,
            0,
        )
        + tcp_options
        + data
    )
    if ip6:
        ext = bytes((6, 0)) + bytes(6)
        ip = struct.pack("!IHBB", 6 << 28, len(t) + len(ext) + extra, 0, 64)
        ip += src.to_bytes(16, "big") + dst.to_bytes(16, "big") + ext
        et = b"\x86\xdd"
    else:
        h = 20 + len(ip_options)
        ip = (
            struct.pack(
                "!BBHHHBBHII",
                64 + h // 4,
                0,
                h + len(t) + extra,
                0,
                frag,
                64,
                6,
                0,
                src,
                dst,
            )
            + ip_options
        )
        et = b"\x08\x00"
    if vlan:
        et = bytes.fromhex("88a8000181000002") + et
    head = {
        1: bytes(12) + et,
        113: bytes(14) + et,
        276: et + bytes(18),
        0: struct.pack("<I", 30 if ip6 else 2),
        108: struct.pack(">I", 30 if ip6 else 2),
    }.get(link, b"")
    return head + ip + t


def classic(frames, e="<", nano=False, link=1):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    data = bytearray(struct.pack(e + "IHHIIII", magic, 2, 4, 0, 0, 65535, link))
    for i, frame in enumerate(frames):
        data += struct.pack(e + "IIII", 1, i + 1, len(frame), len(frame)) + frame
    return data


def padded(data):
    return data + bytes(-len(data) % 4)


def ng_block(e, kind, data):
    size = len(data) + 12
    return struct.pack(e + "II", kind, size) + data + struct.pack(e + "I", size)


def section(e, ifaces):
    result = ng_block(e, 0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    for link, res, offset, snap in ifaces:
        options = struct.pack(e + "HHB3xHHqI", 9, 1, res, 14, 8, offset, 0)
        result += ng_block(e, 1, struct.pack(e + "HHI", link, 0, snap) + options)
    return result


def ng_packet(e, frame, iface=0, ticks=1024, kind=6):
    if kind == 3:
        return ng_block(e, kind, struct.pack(e + "I", len(frame)) + padded(frame))
    header = struct.pack(
        e + ("IIIII" if kind == 6 else "HHIIII"),
        *([iface] if kind == 6 else [iface, 0]),
        ticks >> 32,
        ticks % WRAP,
        len(frame),
        len(frame),
    )
    return ng_block(e, kind, header + padded(frame))


def rows(events, kind):
    return [x for x in events if x["type"] == kind]


def only(events, kind):
    found = rows(events, kind)
    assert len(found) == 1, (kind, found)
    return found[0]


class Cli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def put(self, name, frames, **kwargs):
        path = self.base / name
        path.write_bytes(classic(frames, **kwargs))
        return path

    def cli(self, *args, fail=False):
        proc = subprocess.run(
            [EXE, "--json", *map(str, args)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=self.base,
            check=False,
            timeout=60,
        )
        if fail:
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertNotIn("panicked", proc.stderr)
            return proc.stderr
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(line) for line in proc.stdout.splitlines()]

    if os.name == "nt" or os.getenv("PCAPX_TEST_WINDOWS") == "1":

        def test_windows_portable_menu(self):
            left = self.put(
                "客户端 抓包.pcap", [tcp(42, MARKER[:2]), tcp(44, MARKER[2:])]
            )
            right = self.put("server & test.pcap", [tcp(42, MARKER)])
            quoted = f'"{left.name}"'
            answers = [
                "1",
                quoted,
                "12:34:56:78",
                "2",
                quoted,
                "u32:0x12345678",
                "3",
                quoted,
                "4",
                quoted,
                "0",
                "导出 文件",
                "5",
                quoted,
                right.name,
                "0",
                "",
            ]
            proc = subprocess.run(
                [EXE],
                input="\r\n".join(answers).encode("utf-8"),
                capture_output=True,
                cwd=self.base,
                timeout=60,
                check=True,
            )
            result = proc.stdout.decode("utf-8")
            self.assertNotIn("处理失败", proc.stderr.decode("utf-8"))
            for fragment in [
                "Windows 便携版",
                "mode=raw matches=0",
                "mode=stream matches=1",
                "frames=[1, 2]",
                "stream=0 A=",
                "a2b unique=4",
                "matched=4 left_only=0 right_only=0 different=0",
            ]:
                self.assertIn(fragment, result)
            self.assertEqual(
                (self.base / "导出 文件" / "stream-0-a2b-42.bin").read_bytes(), MARKER
            )
            self.assertFalse(list(self.base.rglob("*.pcapx")))

    def test_raw_reassembled_and_exact_sources(self):
        f = self.put(
            "q",
            [
                tcp(99, flags=2),
                tcp(102, b"\x56\x78X"),
                tcp(100, b"\x12\x34"),
                tcp(100, MARKER),
                tcp(900, MARKER[::-1], rev=True),
            ],
        )
        for raw in (True, False):
            ev = self.cli(
                "search", f, "--u32", "0x12345678", *(["--raw"] if raw else [])
            )
            first, second = rows(ev, "hit")
            self.assertEqual(
                [i["frame"] for i in first["sources"]], [4] if raw else [3, 2]
            )
            self.assertEqual(second["direction"], "b2a")
            for hit, expected in [(first, MARKER), (second, MARKER[::-1])]:
                payload = b"".join(
                    f.read_bytes()[s["offset"] : s["offset"] + s["bytes"]]
                    for s in hit["sources"]
                )
                self.assertEqual(payload, expected)
            self.assertEqual(
                only(ev, "search_summary")["repeat_bytes"], None if raw else 4
            )
            self.assertEqual((self.base / "q.pcapx").exists(), not raw)
        self.assertTrue(only(self.cli("info", f), "capture")["reused"])
        self.assertEqual(
            only(
                self.cli("search", f, "--hex", "12:34:56:78", "--from-ns", 1000003001),
                "search_summary",
            )["matches"],
            0,
        )

    def test_gap_conflict_and_export(self):
        f = self.put(
            "q",
            [
                tcp(105, b"FGH"),
                tcp(100, b"ABCDE"),
                tcp(101, b"BCDEfg"),
                tcp(110, b"KLM", extra=4),
            ],
        )
        ev = self.cli(
            "reassemble", f, "--direction", "a2b", "--out-dir", "out", "--segments"
        )
        self.assertEqual(
            [PureWindowsPath(v["file"]).name for v in rows(ev, "export")],
            ["stream-0-a2b-100.bin", "stream-0-a2b-110.bin"],
        )
        self.assertEqual(
            [
                (self.base / PureWindowsPath(v["file"]).as_posix()).read_bytes()
                for v in rows(ev, "export")
            ],
            [b"ABCDEFGH", b"KLM"],
        )
        self.assertEqual(
            [(g["seq"], g["end"]) for g in rows(ev, "gap")], [(108, 110), (113, 117)]
        )
        self.assertEqual(
            only(ev, "stream_summary")["metrics"],
            {
                "unique_bytes": 11,
                "repeat_bytes": 4,
                "conflict_bytes": 2,
                "conflict_ranges": 1,
                "gaps": 2,
                "gap_bytes": 6,
            },
        )
        self.assertEqual(
            only(ev, "overlap_conflict")["conflict"],
            {"first_frame": 1, "other_frame": 3, "seq": 105, "end": 107},
        )
        self.assertIn(
            "refusing to overwrite",
            self.cli("stream", f, "--out-dir", "out", fail=True),
        )
        self.assertFalse(rows(self.cli("search", f, "--text", "HK"), "hit"))
        self.assertTrue(rows(self.cli("search", f, "--text", "fg", "--raw"), "hit"))
        self.assertFalse(rows(self.cli("search", f, "--text", "fg"), "hit"))

    def test_overlap_matches_and_batch(self):
        f = self.put("f", [tcp(1, b"aaaa"), tcp(5, bytes(range(8)))])
        pattern = self.base / "patterns"
        pattern.write_text(
            "# IDs\ntext:aa\ntext:aaa\nhex:61:61\nu64:0x0001020304050607\n"
        )
        ev = self.cli("search", f, "--patterns", pattern, "--count")
        self.assertEqual([n["matches"] for n in rows(ev, "pattern")], [3, 2, 1, 0])
        self.assertEqual(len(rows(self.cli("search", f, "--text", "aa"), "hit")), 3)
        ev = self.cli(
            "search", f, "--text", "aa", "--raw", "--stop-after", 2, "--limit", 1
        )
        summary = only(ev, "search_summary")
        self.assertTrue(summary["partial"])
        self.assertEqual((summary["matches"], summary["shown"]), (2, 1))
        for args in [
            [],
            ["--u32", WRAP],
            ["--hex", "f"],
            ["--hex", "xyz1"],
            ["--text", ""],
            ["--text", "a", "--stream", 3],
        ]:
            self.cli("search", f, *args, fail=True)

    def test_many_windows_and_large_pattern(self):
        unit = bytes(range(256))
        data = unit * 3276
        f = self.put(
            "f", [tcp(100 + i, data[i : i + 3000]) for i in range(0, len(data), 3000)]
        )
        for target in [unit[253:] + unit[:10], unit * 256]:
            pat = self.base / "pat"
            pat.write_text(target.hex())
            ev = self.cli("search", f, "--patterns", pat, "--count")
            self.assertEqual(
                only(ev, "pattern")["matches"], 3275 if len(target) == 13 else 3021
            )

    def test_links_ipv6_options_classic(self):
        for n, (link, ip6) in enumerate(
            [
                (0, False),
                (108, True),
                (101, False),
                (228, False),
                (229, True),
                (1, True),
                (1, False),
                (113, True),
                (276, False),
            ]
        ):
            frame = tcp(
                7,
                MARKER,
                ip6=ip6,
                link=link,
                vlan=link == 1,
                ip_options=bytes(12),
                tcp_options=bytes(8),
            )
            f = self.put(
                str(n),
                [frame + b"PADDING"],
                link=link,
                e=">" if n % 2 else "<",
                nano=n % 3 == 0,
            )
            ev = self.cli("search", f, "--hex", MARKER.hex(), "--text", "PADDING")
            hit = only(ev, "hit")
            self.assertEqual(
                hit["sources"][0]["time_ns"], 10**9 + (1 if n % 3 == 0 else 1000)
            )
            self.assertEqual(only(ev, "capture")["stats"]["payload_bytes"], 4)

    def test_pcapng_sections_interfaces_and_timestamps(self):
        le, be = "<", ">"
        b = section(le, [(1, 9, 1, 65535), (113, 0x8A, -1, 65535)])
        b += ng_packet(le, tcp(11, b"ab"), ticks=3)
        b += ng_packet(le, tcp(13, b"cd", link=113), iface=1, ticks=1536)
        b += ng_block(le, 0x1234, bytes(12))
        b += section(be, [(276, 6, 0, 65535)])
        b += ng_packet(be, tcp(15, b"ef", link=276), kind=2)
        b += ng_packet(be, tcp(17, b"gh", link=276), kind=3)
        f = self.base / "ng"
        f.write_bytes(b)
        ev = self.cli("search", f, "--text", "abcdefgh")
        self.assertEqual(only(ev, "capture")["stats"]["missing_timestamp"], 1)
        src = only(ev, "hit")["sources"]
        self.assertEqual(
            [s["time_ns"] for s in src], [10**9 + 3, 500000000, 1024000, None]
        )
        self.assertEqual(
            b"".join(b[s["offset"] : s["offset"] + 2] for s in src), b"abcdefgh"
        )

    def test_ignored_frames_and_truncation(self):
        f = self.put(
            "f",
            [
                tcp(0, b"fake", frag=0x2000),
                tcp(4, b"fake", frag=1),
                b"short",
                tcp(12, b"", extra=8),
                tcp(20, b"ok"),
            ],
        )
        ev = self.cli("stream", f, "--direction", "a2b")
        st = only(ev, "capture")["stats"]
        self.assertEqual(
            (st["ip_fragments"], st["short_headers"], st["truncated_payloads"]),
            (2, 1, 1),
        )
        self.assertEqual(only(ev, "stream_summary")["metrics"]["gap_bytes"], 8)
        self.assertEqual(
            only(self.cli("info", self.put("bad", [bytes(30)], link=999)), "capture")[
                "stats"
            ]["unsupported_link"],
            1,
        )

    def test_bidirectional_diff_segmentation_ack_holes(self):
        syn = [tcp(99, flags=2), tcp(199, rev=True, flags=18, ack=100)]
        left = self.put(
            "l",
            syn
            + [
                tcp(100, b"abcdefghi"),
                tcp(101, b"bc"),
                tcp(200, b"resp", rev=True, ack=109),
            ],
        )
        right = self.put(
            "r",
            syn
            + [
                tcp(104, b"ef"),
                tcp(100, b"aB"),
                tcp(108, b"ij"),
                tcp(200, b"re", rev=True, ack=109),
                tcp(202, b"sp", rev=True, ack=109),
            ],
        )
        ev = self.cli("diff", left, right)
        self.assertEqual(only(ev, "pair")["basis"], "shared_isn")
        expected = {
            "matched": 8,
            "left_only": 4,
            "right_only": 1,
            "different": 1,
            "ranges": 4,
        }
        self.assertEqual(only(ev, "diff_summary")["bytes"], expected)
        diffs = rows(ev, "difference")
        self.assertEqual(
            [(d["range"]["kind"], d["range"]["seq"], d["range"]["end"]) for d in diffs],
            [
                ("different", 101, 102),
                ("left_only", 102, 104),
                ("left_only", 106, 108),
                ("right_only", 109, 110),
            ],
        )
        self.assertEqual([d["ack_covers"] for d in diffs], [None, True, True, False])
        self.assertEqual([d["range"]["ack_frame"] for d in diffs], [None, 6, 6, 5])
        ev = self.cli("diff", left, right, "--limit", 0)
        self.assertEqual(only(ev, "diff_summary")["bytes"], expected)
        self.assertFalse(rows(ev, "difference"))
        ev = self.cli("diff", right, left)
        self.assertEqual(
            only(ev, "diff_summary")["bytes"], dict(expected, left_only=1, right_only=4)
        )

    def test_syn_retransmission_reuse_and_midstream_ambiguity(self):
        a = [tcp(10, flags=2), tcp(10, flags=2), tcp(11, b"123"), tcp(14, flags=4)]
        b = [tcp(20, flags=2), tcp(21, b"456")]
        f = self.put("f", a + b)
        g = self.put("g", b + a)
        ev = self.cli("diff", f, g)
        self.assertEqual(
            [(v["left_stream"], v["right_stream"]) for v in rows(ev, "pair")],
            [(0, 1), (1, 0)],
        )
        self.assertEqual(only(ev, "diff_summary")["bytes"]["matched"], 6)
        h = self.put("h", [tcp(11, b"123")])
        ev = self.cli("diff", f, h)
        self.assertEqual(len(rows(ev, "unpaired")), 3)
        self.assertFalse(rows(ev, "pair"))
        ev = self.cli("diff", f, h, "--left-stream", 0, "--right-stream", 0)
        self.assertEqual(only(ev, "diff_summary")["bytes"]["matched"], 3)
        ev = self.cli("diff", self.put("e", a), self.put("d", b))
        self.assertEqual(len(rows(ev, "unpaired")), 2)

    def test_reordered_handshake_and_ack_only(self):
        f = self.put(
            "f",
            [tcp(900, flags=18, ack=100, rev=True), tcp(99, flags=2), tcp(100, b"abc")],
        )
        g = self.put("g", [tcp(901, flags=16, ack=103, rev=True)])
        ev = self.cli("diff", f, g)
        self.assertEqual(only(ev, "pair")["basis"], "tuple_only")
        self.assertIsNone(only(ev, "difference")["ack_covers"])
        self.assertFalse(rows(self.cli("info", g, "--direction", "a2b"), "flow"))
        h = self.put("h", [tcp(900, flags=18, ack=100, rev=True), tcp(199, flags=2)])
        self.assertEqual(len(rows(self.cli("info", h), "flow")), 2)

    def test_manual_nat_and_unknown_endpoints(self):
        f = self.put("f", [tcp(1, b"hello")])
        g = self.put("g", [tcp(1, b"hello", rev=True, port=1234)])
        ev = self.cli("diff", f, g)
        self.assertEqual(len(rows(ev, "unpaired")), 2)
        ev = self.cli(
            "diff", f, g, "--left-stream", 0, "--right-stream", 0, "--flip-right"
        )
        self.assertEqual(only(ev, "diff_summary")["bytes"]["matched"], 5)
        self.cli("diff", f, g, "--flip-right", fail=True)
        self.cli("diff", f, g, "--left-stream", 0, fail=True)

    def test_sequence_wrap_and_overlap_alignment(self):
        f = self.put("f", [tcp(WRAP - 2, b"AB"), tcp(0, b"CD"), tcp(WRAP - 1, b"BC")])
        g = self.put("g", [tcp(0, b"CD"), tcp(WRAP - 2, b"AB")])
        for path in [f, g]:
            ev = self.cli("search", path, "--text", "ABCD")
            self.assertEqual(only(ev, "hit")["raw_seq"], WRAP - 2)
        ev = self.cli("diff", f, g, "--direction", "a2b")
        self.assertEqual(only(ev, "direction")["right_shift"], WRAP)
        self.assertEqual(only(ev, "diff_summary")["bytes"]["matched"], 4)
        h = self.put(
            "h", [tcp(n, b"x") for n in [1, 2**30, 2**31, 3 * 2**30, WRAP + 1]]
        )
        ev = self.cli("diff", h, self.put("k", [tcp(1, b"x")]))
        self.assertEqual(only(ev, "diff_summary")["unresolved_directions"], 1)
        ev = self.cli(
            "diff",
            h,
            self.base / "k",
            "--left-stream",
            0,
            "--right-stream",
            0,
            "--a2b-wraps",
            1,
        )
        self.assertEqual(only(ev, "diff_summary")["bytes"]["matched"], 1)

    def test_flow_filters_and_isolation(self):
        f = self.put(
            "f", [tcp(0, b"aaa"), tcp(3, b"bbb", rev=True), tcp(3, b"bbb", port=2222)]
        )
        self.assertFalse(rows(self.cli("search", f, "--text", "ab"), "hit"))
        for switch in [["--port", 2222], ["--stream", 1], ["--direction", "a2b"]]:
            self.assertEqual(
                only(self.cli("search", f, "--text", "bbb", *switch), "hit")["stream"],
                1,
            )
        self.assertEqual(
            len(rows(self.cli("info", f, "--ip", "192.168.0.1"), "flow")), 0
        )

    def test_unicode_external_cache_and_windows_pattern_file(self):
        folder = self.base / "带空格 的目录"
        folder.mkdir()
        samples = []
        for n in ["一", "二"]:
            sub = folder / n
            sub.mkdir()
            f = self.put(sub / "抓包 & (client).pcap", [tcp(31, MARKER + n.encode())])
            samples.append(f)
        patterns = folder / "查询 列表.txt"
        patterns.write_bytes(b"\xef\xbb\xbfu32:0x12345678\r\n" + "text:一\r\n".encode())
        dest = folder / "索引 缓存"
        for f, expected in zip(samples, (2, 1)):
            args = ["search", f, "--patterns", patterns, "--cache-dir", dest]
            ev = self.cli(*args)
            self.assertEqual(only(ev, "search_summary")["matches"], expected)
            self.assertFalse(only(ev, "capture")["reused"])
            self.assertTrue(only(self.cli(*args), "capture")["reused"])
            self.assertEqual(list(f.parent.iterdir()), [f])
        self.assertEqual(len(list(dest.glob("*.pcapx"))), 2)
        # Keep both size and mtime unchanged: the new file identity matters.
        f = samples[0]
        old = f.stat()
        replacement = f.with_suffix(".new")
        replacement.write_bytes(f.read_bytes().replace(MARKER, bytes(4)))
        os.utime(replacement, ns=(old.st_atime_ns, old.st_mtime_ns))
        replacement.replace(f)
        self.assertIn("stale", self.cli("info", f, "--cache-dir", dest, fail=True))

    def test_post_close_data_does_not_extend_the_old_connection(self):
        for flag in (4, 17):
            data = [tcp(10, b"old"), tcp(13, flags=flag), tcp(13, b"new")]
            f = self.put(f"closed-{flag}", data)
            result = self.cli("search", f, "--text", "oldnew")
            self.assertEqual(only(result, "search_summary")["matches"], 0)
            streams = rows(self.cli("info", f), "flow")
            self.assertEqual(len(streams), 2)
            self.assertTrue(streams[1]["sides"][0]["ambiguous_seq"])
        f = self.put(
            "close-reverse",
            [
                tcp(1, b"abc"),
                tcp(4, flags=17),
                tcp(2, b"bc"),
                tcp(200, b"still-open", rev=True),
            ],
        )
        self.assertEqual(only(self.cli("info", f), "capture")["streams"], 1)

    def test_minimum_signed_timestamp_distinct_from_untimed(self):
        f = self.base / "early.pcapng"
        f.write_bytes(
            section("<", [(1, 9, -9223372037, 65535)])
            + ng_packet("<", tcp(4, b"first"), ticks=145224192)
            + ng_packet("<", tcp(9, b"untimed"), kind=3)
        )
        rows_found = self.cli("search", f, "--text", "firstuntimed")
        self.assertEqual(
            [s["time_ns"] for s in only(rows_found, "hit")["sources"]],
            [-(1 << 63), None],
        )

    def test_legacy_tcp_index_must_not_restore_pre_reset_semantics(self):
        f = self.put("past", [tcp(10, b"old"), tcp(13, flags=4), tcp(13, b"new")])
        old = b"PCAPX02\0" + b"legacy"
        index = self.base / "past.pcapx"
        index.write_bytes(old)
        result = self.cli("search", f, "--text", "oldnew")
        self.assertEqual(only(result, "search_summary")["matches"], 0)
        self.assertEqual(index.read_bytes(), old)
        self.cli("index", f, fail=True)
        self.cli("index", f, "--rebuild")
        self.assertEqual(index.read_bytes()[:8], b"PCAPX03\0")
        self.assertTrue(only(self.cli("info", f), "capture")["reused"])

    def test_malformed_cache_and_atomic_replacement(self):
        f = self.put("f", [tcp(13, b"abc")])
        self.cli("info", f, "--no-cache")
        idx = self.base / "f.pcapx"
        self.assertFalse(idx.exists())
        self.cli("index", f)
        saved = idx.read_bytes()
        self.put("f", [tcp(13, b"abcd")])
        self.assertIn("stale", self.cli("info", f, fail=True))
        self.assertEqual(idx.read_bytes(), saved)
        self.cli("info", f, "--rebuild")

        def corrupt(pos):
            b = bytearray(idx.read_bytes())
            b[pos] ^= 1
            idx.write_bytes(b)

        corrupt(48 + 24)
        self.cli("search", f, "--text", "abc", fail=True)
        self.cli("index", f, "--rebuild")
        corrupt(-2)
        self.cli("info", f, fail=True)
        self.cli("index", f, "--rebuild")
        saved = idx.read_bytes()
        f.write_bytes(f.read_bytes()[:-3])
        self.cli("index", f, "--rebuild", fail=True)
        self.assertEqual(idx.read_bytes(), saved)
        idx.write_text("unrelated file")
        self.cli("index", f, "--rebuild", fail=True)
        self.assertEqual(idx.read_text(), "unrelated file")

    def test_bad_containers(self):
        ng = section("<", [(1, 6, 0, 65535)])
        bad_trailer = ng[:-1] + b"\x01"
        f = self.base / "bad"
        cases = [
            b"",
            b"abc",
            b"bad!",
            classic([])[:23],
            classic([tcp(11)])[:-1],
            ng[:17],
            bad_trailer,
            ng + ng_packet("<", tcp(1), iface=2),
            ng + ng_block("<", 6, b""),
            ng + struct.pack("<II", 6, 0xFFFFFFFC),
        ]
        for bad in cases:
            f.write_bytes(bad)
            self.cli("info", f, fail=True)
            self.assertFalse((self.base / "bad.pcapx").exists())

    def test_sort_spill_many_runs(self):
        # More than 32 runs with --sort-mib 1, exercising multi-pass merging.
        n = 660000
        f = self.base / "runs"
        record = struct.Struct("<IIII")
        with f.open("wb") as out:
            out.write(classic([]))
            for i in range(n - 1, -1, -1):
                data = tcp(1 + i, bytes([i % 251]), port=2000 + i % 2)
                out.write(record.pack(1, 1, len(data), len(data)) + data)
        ev = self.cli(
            "reassemble", f, "--sort-mib", 1, "--direction", "a2b", "--limit", 1
        )
        self.assertEqual(
            [s["metrics"]["unique_bytes"] for s in rows(ev, "stream_summary")],
            [n // 2] * 2,
        )
        self.assertEqual(
            [s["metrics"]["gap_bytes"] for s in rows(ev, "stream_summary")],
            [n // 2 - 1] * 2,
        )
        self.assertEqual(
            only(
                self.cli("search", f, "--hex", "0001", "--sort-mib", 1),
                "search_summary",
            )["matches"],
            0,
        )

    def test_randomized_first_seen_against_byte_map(self):
        # Oracle is deliberately byte-at-a-time; no interval or sort logic.
        rng = random.Random(615)
        n = 141
        sources = [rng.randbytes(278) for _ in range(n)]

        def anchor(i):
            return ((WRAP - 128 + i) % WRAP) + 1  # observed ISN + SYN

        def generate(name):
            packets = []
            entries = []
            for i in range(n):
                base = anchor(i)
                packets.append(tcp(base - 1, flags=2, port=4000 + i))
                for _ in range(29):
                    start = rng.randrange(250)
                    data = bytearray(sources[i][start : start + rng.randrange(1, 45)])
                    if rng.randrange(4) == 0:
                        data[rng.randrange(len(data))] ^= 0x71
                    entries.append((i, start, data))
            rng.shuffle(entries)
            observed = [{} for _ in range(n)]
            counts = [
                {"unique_bytes": 0, "repeat_bytes": 0, "conflict_bytes": 0}
                for _ in range(n)
            ]
            for i, start, data in entries:
                packets.append(tcp(anchor(i) + start, data, port=4000 + i))
                for pos, byte in enumerate(data, start):
                    first = observed[i].get(pos)
                    if first is None:
                        observed[i][pos] = byte
                        counts[i]["unique_bytes"] += 1
                    elif first == byte:
                        counts[i]["repeat_bytes"] += 1
                    else:
                        counts[i]["conflict_bytes"] += 1
            f = self.put(name, packets)
            ev = self.cli(
                "stream",
                f,
                "--direction",
                "a2b",
                "--limit",
                0,
                "--out-dir",
                "export-" + name,
            )
            reconstructed = [{} for _ in range(n)]
            for run in rows(ev, "export"):
                i = run["stream"]
                data = (
                    self.base / PureWindowsPath(run["file"]).as_posix()
                ).read_bytes()
                reconstructed[i].update(enumerate(data, run["seq"] - (anchor(i))))
            self.assertEqual(observed, reconstructed)
            for summary in rows(ev, "stream_summary"):
                for k, v in counts[summary["stream"]].items():
                    self.assertEqual(summary["metrics"][k], v)
            return f, observed

        a, left = generate("left")
        b, right = generate("right")
        ev = self.cli("diff", a, b, "--direction", "a2b", "--limit", 500)
        self.assertEqual(only(ev, "diff_summary")["pairs"], n)
        actual = [{} for _ in range(n)]
        for diff in rows(ev, "difference"):
            i = diff["left_stream"]
            self.assertEqual(diff["right_stream"], i)
            r = diff["range"]
            for seq in range(r["seq"], r["end"]):
                actual[i][seq - (anchor(i))] = r["kind"]
        for i, (l, r) in enumerate(zip(left, right)):
            expected = {}
            for p in l.keys() | r.keys():
                if p not in r:
                    expected[p] = "left_only"
                elif p not in l:
                    expected[p] = "right_only"
                elif l[p] != r[p]:
                    expected[p] = "different"
            self.assertEqual(actual[i], expected)
        ev = self.cli("search", a, "--hex", "00", "--limit", 10000)
        self.assertEqual(
            sorted((h["stream"], h["seq"]) for h in rows(ev, "hit")),
            sorted(
                (i, anchor(i) + pos)
                for i, m in enumerate(left)
                for pos, v in m.items()
                if not v
            ),
        )

    @unittest.skipUnless(Path(TSHARK).exists(), "tshark not installed")
    def test_tshark_frame_cross_check(self):
        f = self.put(
            "trace",
            [
                tcp(100, flags=2),
                tcp(101, b"prefix"),
                tcp(107, MARKER),
                tcp(107, MARKER),
                tcp(111, b"123" + MARKER + b"ABC"),
                tcp(121, MARKER[:2]),
                tcp(123, MARKER[2:]),
            ],
        )
        proc = subprocess.run(
            [
                TSHARK,
                "-n",
                "-r",
                f,
                "-Y",
                "tcp.payload contains 12:34:56:78",
                "-T",
                "fields",
                "-e",
                "frame.number",
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        expected = list(map(int, proc.stdout.splitlines()))
        self.assertEqual(expected, [3, 4, 5])
        events = self.cli("search", f, "--raw", "--u32", "0x12345678", "--endian", "be")
        self.assertEqual(
            [h["sources"][0]["frame"] for h in rows(events, "hit")], expected
        )
        events = self.cli("search", f, "--u32", "0x12345678", "--endian", "be")
        self.assertEqual(
            [[s["frame"] for s in h["sources"]] for h in rows(events, "hit")],
            [[3], [5], [6, 7]],
        )


if __name__ == "__main__":
    unittest.main()
