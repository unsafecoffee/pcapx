"""Offline multi-file workflows. Check output with an independent byte reader."""

import json
import os
import random
import subprocess
import sys
import time
import unittest
from pathlib import Path

import test_time
from test_cli import MARKER, tcp
from test_time import BASE, EXE, SEC, exported, only, pcap, rows


@unittest.skipUnless(
    os.name == "posix" and not os.getenv("PCAPX_TEST_WINDOWS"), "Unix CLI"
)
class Workflows(unittest.TestCase):
    setUp = test_time.TimeCLI.setUp
    run_cmd = test_time.TimeCLI.run_cmd

    def save(self, n, *data):
        p = self.ring / f"test.pcap{n}"
        p.write_bytes(pcap([(BASE + ts, d, len(d)) for ts, d in data]))
        return p

    def test_boundaries_and_gaps_are_separate_from_file_errors(self):
        self.save(4, (0, b"a"), (20, b"b"), (10, b"c"))
        self.save(0, (100, b"d"), (101, b"e"))
        at = ("--at", str(BASE))
        check = self.run_cmd("check", self.ring, *at)
        s = only(check, "check_summary")
        self.assertEqual(s["matches"], 5)
        self.assertFalse(s["partial"])
        self.assertEqual(s["backwards"], 1)
        self.assertEqual(
            s["coverage"],
            {
                "status": "both_edges_outside",
                "outside": True,
                "before_ns": 30 * SEC,
                "after_ns": 30 * SEC - 102,
            },
        )
        self.assertEqual(only(check, "span_gap")["duration_ns"], 79)
        self.run_cmd(
            "slice", self.ring, *at, "--require-coverage", "-o", self.out, fail=True
        )
        self.assertIn("both_edges_outside", self.err)
        self.assertFalse(self.out.exists())
        end = ("--from", str(BASE), "--to", str(BASE + 102))
        r = self.run_cmd("slice", self.ring, *end, "--require-coverage", "-o", self.out)
        self.assertEqual(only(r, "time_summary")["coverage"]["status"], "bracketed")
        hole = self.run_cmd(
            "check", self.ring, "--from", str(BASE + 22), "--to", str(BASE + 90)
        )
        self.assertEqual(only(hole, "check_summary")["matches"], 0)
        self.assertEqual(only(hole, "span_gap")["duration_ns"], 68)
        expired = self.run_cmd("check", self.ring, "--from", "1", "--to", "2")
        self.assertEqual(only(expired, "check_summary")["coverage"]["before_ns"], SEC)

    def test_derived_skipped_by_marker_not_filename(self):
        self.save(4, (0, b"alpha"), (1, b"beta"))
        dest = self.ring / "test.pcap1"
        self.run_cmd("slice", self.ring, "--at", str(BASE), "-o", dest)
        copy = self.ring / "renamed"
        dest.rename(copy)
        summary = lambda *a: only(self.run_cmd("timeline", *a), "time_summary")
        a = summary(self.ring)
        self.assertEqual((a["matches"], a["derived_skipped"]), (2, 1))
        self.assertEqual(summary(copy)["matches"], 2)
        self.assertEqual(summary(self.ring, "--include-derived")["matches"], 4)
        self.assertEqual(summary(self.ring)["matches"], 2)
        self.assertEqual([f[2] for f in exported(copy)], [b"alpha", b"beta"])

    def test_allow_tail_cannot_hide_other_damage(self):
        self.save(3, (0, b"stable"))
        d = self.save(4, (SEC, b"start"), (SEC + 1, b"incomplete"))
        d.write_bytes(d.read_bytes()[:-2])
        args = (
            "slice",
            self.ring,
            "--at",
            str(BASE),
            "--before",
            "0s",
            "--after",
            "1ns",
            "-o",
            self.out,
        )
        self.run_cmd(*args, fail=True)
        unknown = self.ring / "bad.pcap1"
        unknown.write_bytes(b"noncapture")
        self.run_cmd(*args, "--allow-tail", fail=True)
        unknown.write_bytes(
            test_time.section("<", [(1, 9, 0, 65535)])
            + test_time.ng_packet("<", b"untimed", kind=3)
        )
        self.run_cmd(*args, "--allow-tail", fail=True)
        unknown.write_bytes(d.read_bytes()[:10])
        self.run_cmd(*args, "--allow-tail", fail=True)
        unknown.unlink()
        result = only(self.run_cmd(*args, "--allow-tail"), "time_summary")
        self.assertEqual(
            (result["matches"], result["partial"], result["incomplete_tails"]),
            (1, True, 1),
        )
        self.assertEqual(list(exported(self.out)), [(BASE, 1, b"stable", 6)])

    def test_preserve_outside_input_tree_checkpoint_and_manifest(self):
        self.save(0, (5, b"new"), (20, b"excluded"))
        self.save(4, (0, b"old"), (1, b"next"))
        before = {p: p.read_bytes() for p in self.ring.iterdir()}
        args = ("preserve", self.ring, "--from", str(BASE), "--to", str(BASE + 20))
        self.run_cmd(*args, "-o", self.ring / "evidence", fail=True)
        self.assertFalse((self.ring / "evidence").exists())
        r = self.run_cmd(*args, "-o", self.out)
        s = only(r, "preserve_summary")
        manifest = json.loads((self.out / "manifest.json").read_text())
        self.assertEqual(s, dict(manifest, type="preserve_summary"))
        self.assertEqual((s["sweeps"], s["matches"], s["rotations"]), (1, 3, 0))
        self.assertEqual(
            [Path(p["path"]).name for p in s["parts"]], ["test.pcap4", "test.pcap0"]
        )
        self.assertEqual([p["output_first_frame"] for p in s["parts"]], [1, 3])
        self.assertEqual(
            [p[2] for p in exported(self.out / "fault.pcapng")],
            [b"old", b"next", b"new"],
        )
        self.assertFalse((self.out / "parts").exists())
        self.assertEqual(self.out.stat().st_mode & 0o077, 0)
        self.run_cmd(*args, "-o", self.out, fail=True)
        self.assertEqual(before, {p: p.read_bytes() for p in self.ring.iterdir()})

    def test_preserve_failure_keeps_verified_data_and_reports_reason(self):
        self.save(0, (100, b"one"))
        self.save(4, (200, b"two"))
        (self.ring / "bad.pcap").write_bytes(b"oops")
        self.run_cmd(
            "preserve", self.ring, "--at", str(BASE), "-o", self.out, fail=True
        )
        manifest = json.loads((self.out / "manifest.json").read_text())
        self.assertTrue(manifest["partial"])
        self.assertEqual((manifest["errors"], manifest["matches"]), (1, 2))
        self.assertFalse(manifest["published"])
        self.assertFalse((self.out / "fault.pcapng").exists())
        self.assertEqual(
            [
                next(exported(file))[2]
                for file in sorted((self.out / "parts").glob("*.pcapng"))
            ],
            [b"one", b"two"],
        )

    def test_preserve_saves_before_wait_deduplicates_appends_and_keeps_overwritten_slot(
        self,
    ):
        now = time.time_ns()
        f = self.ring / "slot.pcap4"
        g = self.ring / "slot.pcap0"
        f.write_bytes(pcap([(now - 300, b"first", 5)]))
        whole = pcap([(now - 200, b"second", 6), (now, b"third", 5)])
        g.write_bytes(whole[:-1])
        args = [
            EXE,
            "--json",
            "preserve",
            self.ring,
            "--from",
            str(now - 100000000),
            "--to",
            str(now + 2 * SEC),
            "--wait",
            "1.25s",
            "--poll",
            "40ms",
            "-o",
            self.out,
        ]
        with subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        ) as proc:
            parts = self.out / "parts"
            until = time.monotonic() + 1
            while (
                len(list(parts.glob("*.pcapng"))) < 2
                and time.monotonic() < until
                and proc.poll() is None
            ):
                time.sleep(0.005)
            # Two independent, readable copies exist *during* the wait.
            self.assertIsNone(proc.poll())
            self.assertEqual(
                [next(exported(p))[2] for p in sorted(parts.glob("*.pcapng"))],
                [b"first", b"second"],
            )
            f.write_bytes(pcap([(now + 10, b"reuse", 5)]))
            with g.open("ab") as w:
                w.write(whole[-1:] + pcap([(now + 20, b"more", 4)])[24:])
            stdout, stderr = proc.communicate(timeout=8)
        self.assertEqual(proc.returncode, 0, stderr)
        summary = only(
            [json.loads(line) for line in stdout.splitlines()], "preserve_summary"
        )
        self.assertTrue(summary["wait_limited"])
        self.assertTrue(summary["rotation_risk"])
        self.assertEqual(
            (summary["matches"], summary["rotations"], summary["incomplete_tails"]),
            (5, 1, 0),
        )
        self.assertCountEqual(
            [v[2] for v in exported(self.out / "fault.pcapng")],
            [b"first", b"second", b"third", b"more", b"reuse"],
        )
        log = [
            json.loads(line)
            for line in (self.out / "journal.ndjson").read_text().splitlines()
        ]
        self.assertEqual(
            [v["already_scanned"] for v in rows(log, "snapshot") if v["append"]], [1]
        )

    def window(self):
        return ("--at", str(BASE), "--before", "50ms", "--after", "100ms")

    def test_directory_window_marker_and_tcp_ack(self):
        self.save(3, (-2 * SEC, tcp(99, flags=2)))
        first = self.save(
            4, (-200_000_000, tcp(100, b"ctrl")), (-100_000_000, tcp(104, MARKER[:2]))
        )
        second = self.save(0, (0, tcp(106, MARKER[2:])))
        ack = self.save(1, (200_000_000, tcp(750, rev=True, flags=16, ack=108)))
        args = (self.ring, *self.window(), "--id", "0x12345678")
        r = self.run_cmd("diagnose", *args)
        hit = only(r, "hit")
        self.assertEqual(
            (hit["context_bytes"], hit["direction"], hit["seq"], hit["end"]),
            (2, "a2b", 104, 108),
        )
        self.assertEqual(
            [(s["path"], s["frame"], s["context"]) for s in hit["sources"]],
            [(str(first), 2, True), (str(second), 1, False)],
        )
        self.assertEqual(
            b"".join(
                Path(s["path"]).read_bytes()[s["offset"] : s["offset"] + s["bytes"]]
                for s in hit["sources"]
            ),
            MARKER,
        )
        self.assertEqual(
            hit["tcp_ack"],
            {
                "state": "covers_end",
                "max": 108,
                "source": {"path": str(ack), "frame": 1},
            },
        )
        self.assertEqual(only(r, "stream_diagnosis")["metrics"]["gaps"], 0)
        self.assertEqual(
            only(
                self.run_cmd("search", self.ring, "--hex", "12345678"), "search_summary"
            )["matches"],
            1,
        )
        for extra in [("--context", "0s"), ("--raw",), ("--count", "--port", "77")]:
            self.assertEqual(
                only(self.run_cmd("search", *args, *extra), "search_summary")[
                    "matches"
                ],
                0,
            )
        # Context only is not a match, even when count-only bypasses rendering.
        r = self.run_cmd(
            "search", self.ring, *self.window(), "--text", "ctrl", "--count"
        )
        self.assertEqual(only(r, "search_summary")["matches"], 0)
        self.run_cmd("search", *args, "--from-ns", "1", fail=True)
        self.run_cmd(
            "search", self.ring, "--text", "ctrl", "--context", "1s", fail=True
        )

    def test_context_filters_reused_connections_but_keeps_non_tcp_inside(self):
        self.save(
            4,
            (-800_000_000, tcp(1, b"old")),
            (-700_000_000, tcp(30, b"unrelated", port=2050)),
            (-300_000_000, tcp(100, flags=2)),
            (-100_000_000, tcp(101, b"left")),
        )
        self.save(
            0,
            (0, tcp(105, b"right")),
            (1, b"untouched"),
            (200_000_000, tcp(300, flags=16, rev=True, ack=110)),
            (300_000_000, tcp(501, flags=2)),
            (400_000_000, tcp(502, b"new")),
        )
        r = self.run_cmd(
            "slice", self.ring, *self.window(), "--tcp-context", "-o", self.out
        )
        s = only(r, "time_summary")
        self.assertEqual(
            (
                s["matches"],
                s["context_before"],
                s["context_after"],
                s["context_streams"],
                s["exported"],
            ),
            (2, 2, 1, 1, 5),
        )
        self.assertEqual(
            [p[2] for p in exported(self.out)],
            [
                tcp(100, flags=2),
                tcp(101, b"left"),
                tcp(105, b"right"),
                b"untouched",
                tcp(300, flags=16, rev=True, ack=110),
            ],
        )
        self.assertEqual(only(r, "tcp_quality")["gaps"], 0)
        self.assertEqual(
            only(
                self.run_cmd("search", self.out, "--text", "leftright"),
                "search_summary",
            )["matches"],
            1,
        )
        self.run_cmd(
            "slice",
            self.ring,
            *self.window(),
            "--context",
            "1s",
            "-o",
            self.base / "bad",
            fail=True,
        )
        self.assertFalse((self.base / "bad").exists())

    def test_sequence_hole_reuse_conflict_and_in_window_repeat(self):
        self.save(
            4,
            (-SEC, tcp(10, b"AB")),
            (-990_000_000, tcp(15, b"CD")),
            (-980_000_000, tcp(200, b"EF", port=2001)),
            (-900_000_000, tcp(300, b"match", port=2002)),
        )
        self.save(
            0,
            (0, tcp(201, flags=2, port=2001)),
            (1, tcp(202, b"GH", port=2001)),
            (2, tcp(300, b"match", port=2002)),
            (3, tcp(300, b"mAtch", port=2002)),
        )
        counts = only(
            self.run_cmd(
                "search", self.ring, "--text", "ABCD", "--text", "EFGH", "--count"
            ),
            "search_summary",
        )
        self.assertEqual(
            (
                counts["matches"],
                counts["gaps"],
                counts["repeat_bytes"],
                counts["conflict_bytes"],
            ),
            (0, 1, 9, 1),
        )
        checked = only(self.run_cmd("check", self.ring, "--tcp"), "tcp_quality")
        self.assertEqual(
            (checked["gap_bytes"], checked["gaps"], checked["conflict_bytes"]),
            (3, 1, 1),
        )
        timed = self.run_cmd("diagnose", self.ring, *self.window(), "--text", "match")
        self.assertEqual(only(timed, "hit")["sources"][0]["time_ns"], BASE + 2)
        self.assertEqual(only(timed, "hit")["tcp_ack"]["state"], "not_observed")
        self.assertEqual(
            only(timed, "stream_diagnosis")["metrics"]["conflict_bytes"], 1
        )

    def test_cross_file_source_frame_after_skipping_blocks_and_raw_stop(self):
        filler = tcp(1, b"x" * 12000)
        p = self.save(
            3,
            *[(-20 * SEC + i, filler) for i in range(220)],
            (0, tcp(51, b"target", port=2001)),
        )
        self.save(4, (1, tcp(57, b"target", port=2001)))
        for args in [(), ("--raw",), ("--raw", "--stop-after", "1")]:
            ev = self.run_cmd(
                "search", self.ring, *self.window(), "--text", "target", *args
            )
            src = rows(ev, "hit")[0]["sources"][0]
            self.assertEqual(
                (src["path"], src["frame"], src["offset"]),
                (str(p), 221, p.stat().st_size - 6),
            )
            s = only(ev, "search_summary")
            self.assertEqual(
                (s["matches"], s["partial"]),
                (1, True) if "--stop-after" in args else (2, False),
            )
        self.assertEqual(len(list(self.cache.glob("*.pcapx"))), 0)

    def randomized_slots(self, rng, generation, marker, positions):
        """Assign true byte positions before segmentation, mixing file and packet order."""
        data = bytearray(rng.randbytes(12000))
        for pos in positions:
            data[pos : pos + len(marker)] = marker
        chunks = []
        pos = 0
        while pos < len(data):
            size = min(rng.randint(13, 137), 2400 - pos % 2400)
            chunks.append((pos, bytes(data[pos : pos + size])))
            pos += size
        origin = (1 << 32) - rng.randrange(1000, 9400)
        files = {}
        for part in range(5):
            slot = (part + generation) % 5
            path = self.ring / f"slot.pcap{slot}"
            group = [(p, b) for p, b in chunks if p // 2400 == part]
            group += rng.sample(group, 3)
            rng.shuffle(group)
            endian = rng.choice(["<", ">"])
            records = []
            for frame, (pos, chunk) in enumerate(group, 1):
                ns = (
                    BASE
                    + generation * SEC
                    + part * 10**8
                    + rng.randrange(112) * 10**6
                    + 37
                )
                packet = tcp(origin + pos, chunk)
                records.append((path, frame, ns, pos, chunk, packet))
            if (slot + generation) % 2:
                buf = test_time.section(endian, [(1, 9, 0, 65535)])
                buf += b"".join(
                    test_time.ng_packet(endian, r[-1], ticks=r[2]) for r in records
                )
            else:
                buf = pcap([(r[2], r[-1], len(r[-1])) for r in records], endian=endian)
            path.write_bytes(buf)
            files[path] = records

        def order(path):
            return min(r[2] for r in files[path]), path

        return origin, [rec for path in sorted(files, key=order) for rec in files[path]]

    def test_mixed_slots_random_windows_against_byte_origins(self):
        rng = random.Random(20261227)
        marker = b"!EXC!"
        positions = range(93, 12000 - 8, 197)
        split = context_hits = 0
        for gen in range(24):
            origin, records = self.randomized_slots(rng, gen, marker, positions)
            for trial in range(8):
                start = BASE + gen * SEC + rng.randrange(481) * 10**6 + 37
                end = start + rng.randrange(9, 100) * 10**6
                context = rng.choice([0, 14, 70, 200, 600]) * 10**6
                query = ("--from", start, "--to", end)
                selected = []
                raw = 0
                observed = {}
                for path, frame, ns, pos, chunk, packet in records:
                    if not start - context <= ns < end + context:
                        continue
                    inside = start <= ns < end
                    if inside:
                        raw += chunk.count(marker)
                        selected.append((ns, 1, packet, len(packet)))
                    # Prefer the first in-window instance, otherwise the first
                    # piece of context. Compare the source of each byte.
                    for x, byte in enumerate(chunk, pos):
                        if x not in observed or (inside and not observed[x][0]):
                            observed[x] = (inside, path, frame, ns, byte)
                expected = []
                for pos in positions:
                    pieces = [observed.get(x) for x in range(pos, pos + len(marker))]
                    if all(pieces) and any(p[0] for p in pieces):
                        expected.append(((origin + pos) % (1 << 32), pieces))
                        split += len({(p[1], p[2]) for p in pieces}) > 1
                        context_hits += not all(p[0] for p in pieces)

                with self.subTest(generation=gen, window=trial):
                    args = ("search", self.ring, "--hex", marker.hex(), *query)
                    result = self.run_cmd(*args, "--context", f"{context}ns")
                    self.assertEqual(
                        only(result, "search_summary")["matches"], len(expected)
                    )
                    actual = []
                    for hit in rows(result, "hit"):
                        parts = []
                        for s in hit["sources"]:
                            file = Path(s["path"])
                            offset = s["offset"]
                            readback = file.read_bytes()[offset : offset + s["bytes"]]
                            parts.extend(
                                (not s["context"], file, s["frame"], s["time_ns"], b)
                                for b in readback
                            )
                        actual.append((hit["raw_seq"], parts))
                    self.assertEqual(actual, expected)
                    result = self.run_cmd(*args, "--raw", "--count")
                    self.assertEqual(only(result, "search_summary")["matches"], raw)
                    if selected:
                        dest = self.base / f"slice-{gen}-{trial}.pcapng"
                        self.run_cmd("slice", self.ring, *query, "-o", dest)
                        self.assertEqual(list(exported(dest)), selected)
        self.assertGreater(split, 0)
        self.assertGreater(context_hits, 0)

    def clock_pair(
        self, delta, fwd, rev, *, repeat=False, different=False, midstream=False
    ):
        left = [
            (-500, tcp(99, flags=2)),
            (-400, tcp(199, flags=18, rev=True, ack=100)),
            (0, tcp(100, b"request")),
            (1000, tcp(200, b"res", rev=True, ack=107)),
            (1100, tcp(203, b"ponse", rev=True, ack=107)),
        ]
        right = [
            (delta - 450, left[0][1]),
            (delta - 425, left[1][1]),
            (delta + fwd, tcp(100, b"reQ" if different else b"req")),
            (delta + fwd + 10, tcp(103, b"uest")),
            (delta + 1000 - rev, tcp(200, b"response", rev=True, ack=107)),
        ]
        if repeat:
            right.append(right[2])
        start = 2 if midstream else 0
        return self.save(0, *left[start:]), self.save(1, *right[start:])

    def test_clock_causal_bounds_keep_raw_timestamps_and_handle_sign(self):
        for offset in [15_000_000, -52_000_000]:
            left, right = self.clock_pair(offset, 90, 120)
            before = (left.read_bytes(), right.read_bytes())
            r = self.run_cmd(
                "diff", left, right, "--clock-from", "10.0.0.1", "--rebuild"
            )
            c = only(r, "clock_estimate")
            self.assertEqual(c["status"], "bounded")
            self.assertEqual(
                (c["min_offset_ns"], c["max_offset_ns"], c["width_ns"]),
                (offset - 120, offset + 90, 210),
            )
            self.assertEqual(c["right_to_left"]["tightest"]["left_ns"], BASE + 1000)
            self.assertEqual(
                c["left_to_right"]["tightest"]["right_ns"], BASE + offset + 90
            )
            self.assertEqual(c["left_to_right"]["bytes"], 7)
            self.assertEqual(c["right_to_left"]["bytes"], 8)
            self.assertEqual(before, (left.read_bytes(), right.read_bytes()))
            self.assertEqual(only(r, "diff_summary")["bytes"]["matched"], 15)
            self.assertEqual(
                only(
                    self.run_cmd("diff", right, left, "--clock-from", "10.0.0.2"),
                    "clock_estimate",
                )["min_offset_ns"],
                -offset - 90,
            )

    def test_clock_refuses_uncertain_or_contradictory_anchors(self):
        for kwargs, ip, status in [
            ({"repeat": True}, "10.0.0.1", "one_sided"),
            ({"different": True}, "10.0.0.1", "one_sided"),
            ({"midstream": True}, "10.0.0.1", "insufficient"),
            ({}, "10.0.0.9", "insufficient"),
            ({}, "10.0.0.2", "inconsistent"),
        ]:
            l, r = self.clock_pair(400, 10, 40, **kwargs)
            ev = self.run_cmd("diff", l, r, "--clock-from", ip, "--rebuild")
            c = only(ev, "clock_estimate")
            self.assertEqual(c["status"], status)
            self.assertIsNone(c["min_offset_ns"])
            self.assertIsNone(c["max_offset_ns"])
            if kwargs.get("different"):
                diff = only(ev, "difference")["range"]
                self.assertEqual(
                    (diff["left"]["first_time_ns"], diff["right"]["first_time_ns"]),
                    (BASE, BASE + 410),
                )
        self.run_cmd(
            "diff", l, r, "--clock-from", "10.0.0.1", "--direction", "a2b", fail=True
        )

    def test_batch_dates_merged_unsorted_misses_and_unknowns(self):
        self.save(4, (-10, b"minus"), (0, b"zero"), (7, b"seven"))
        self.save(0, (20, b"twenty"), (22, b"two"))
        log = self.base / "events.log"
        log.write_text(
            "\ufeff# ignored\n"
            "错误 [2023-11-15 06:13:20,000000007] ID=1\n"
            "2023-11-14T22:13:20Z 错误 private text\n"
            "不解析的行\n"
            "错误 2023-11-15 06:13:20.000000022+0800\n"
            "错误 2023-11-14 22:13:25+00:00"
        )
        args = (
            "batch",
            self.ring,
            "--log",
            log,
            "--tz",
            "+08:00",
            "--before",
            "10ns",
            "--after",
            "5ns",
        )
        self.run_cmd(*args, "-o", self.out, fail=True)
        self.assertIn("line 4", self.err)
        self.assertFalse(self.out.exists())
        r = self.run_cmd(*args, "--contains", "错误", "-o", self.out)
        self.assertEqual(
            [(e["line"], e["matches"], e["group"]) for e in rows(r, "batch_event")],
            [(3, 2, 0), (2, 2, 0), (5, 2, 0), (6, 0, 1)],
        )
        self.assertEqual([w["matches"] for w in rows(r, "batch_window")], [5, 0])
        self.assertEqual(
            [s[2] for s in exported(self.out / "faults.pcapng")],
            [b"minus", b"zero", b"seven", b"twenty", b"two"],
        )
        text = (self.out / "manifest.json").read_text()
        self.assertNotIn("private text", text)
        self.assertEqual(json.loads(text)["summary"]["unmatched_events"], 1)
        r = self.run_cmd(*args, "--skip-unparsed")
        self.assertEqual(only(r, "batch_summary")["skipped_lines"], [4])

    def test_batch_matches_all_overlapping_events_against_oracle(self):
        rng = random.Random(311)
        times = [rng.randint(-660, 660) for _ in range(350)]
        queries = [rng.randint(-1000, 1000) for _ in range(700)]
        self.save(4, *[(t, str(i).encode()) for i, t in enumerate(times)])
        log = self.base / "events"
        log.write_text("\n".join(str(BASE + t) for t in queries))
        r = self.run_cmd(
            "batch",
            self.ring,
            "--log",
            log,
            "--before",
            "3ns",
            "--after",
            "5ns",
            "-o",
            self.out,
        )
        self.assertEqual(len(rows(r, "batch_event")), len(queries))
        for e in rows(r, "batch_event"):
            at = queries[e["line"] - 1]
            self.assertEqual(e["matches"], sum(at - 3 <= t < at + 5 for t in times))
        expected = [
            i
            for i, t in enumerate(times)
            if any(at - 3 <= t < at + 5 for at in queries)
        ]
        self.assertEqual(
            [int(s[2]) for s in exported(self.out / "faults.pcapng")], expected
        )

    def test_cleanup_protects_open_recent_and_rolling_and_never_changes_inputs(self):
        def named(name, *times):
            p = self.ring / name
            p.write_bytes(pcap([(BASE + t, b"a", 1) for t in times]))
            return p

        self.save(3, (-500, b"rotating"))
        open_file = named("open.pcap", -800)
        old = named("stable.pcap", -100)
        named("overlap.pcap", -5, 300)
        named("backwards.pcap", -3, -6)
        named("empty.pcap")
        hard = named("linked.pcap", -900)
        os.link(hard, self.ring / "hardlink.pcap")
        tail = named("tail.pcap", -8, -7)
        tail.write_bytes(tail.read_bytes()[:-1])
        args = (
            "cleanup",
            self.ring,
            "--keep-from",
            str(BASE),
            "--keep-to",
            str(BASE + 50),
        )
        before = {f: f.read_bytes() for f in self.ring.iterdir()}
        self.assertEqual(only(self.run_cmd(*args), "cleanup_summary")["review"], 0)
        with open_file.open("rb"):
            result = self.run_cmd(*args, "--min-age", "0s")
        report = {Path(f["path"]).name: f for f in rows(result, "cleanup_file")}
        if sys.platform.startswith("linux"):
            self.assertIn("open_descriptor", report["open.pcap"]["reasons"])
            self.assertEqual(only(result, "cleanup_summary")["review"], 1)
        for name, reason in [
            ("test.pcap3", "possible_rotation_slot"),
            ("overlap.pcap", "keep_window"),
            ("backwards.pcap", "out_of_order"),
            ("empty.pcap", "unknown_time"),
            ("linked.pcap", "shared_inode"),
            ("tail.pcap", "incomplete_tail"),
        ]:
            self.assertIn(reason, report[name]["reasons"])
        self.assertEqual(report[old.name]["decision"], "review")
        self.assertTrue(only(result, "cleanup_summary")["preview_only"])
        self.run_cmd(*args, "--delete", fail=True)
        self.assertEqual(before, {f: f.read_bytes() for f in self.ring.iterdir()})
        (self.ring / "unknown.pcap").write_bytes(b"bad!")
        self.run_cmd(*args, "--min-age", "0s", fail=True)
        self.assertIn("incomplete scan", self.err)

    def test_standalone_html_matches_json_escapes_names_and_is_no_clobber(self):
        left = self.save(4, (-100_000_000, tcp(20, MARKER[:2])))
        left.rename(self.ring / "slot & <script>.pcap4")
        self.save(
            0, (0, tcp(22, MARKER[2:])), (1, tcp(300, rev=True, flags=16, ack=24))
        )
        report = self.base / "result.html"
        args = (
            "diagnose",
            self.ring,
            *self.window(),
            "--id",
            "0x12345678",
            "--report",
            report,
        )
        r = self.run_cmd(*args)
        self.assertEqual(only(r, "diagnosis_summary")["status"], "matched")
        html = report.read_text()
        self.assertIn("slot &amp; &lt;script&gt;.pcap4", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("http://", html)
        self.assertIn("已覆盖命中末端", html)
        self.assertIn("窗口外补入 2 字节", html)
        self.assertIn("u32:0x12345678:le", html)
        self.assertIn("u32:0x12345678:be", html)
        self.run_cmd(*args, fail=True)
        self.assertEqual(report.read_text(), html)
        miss = self.base / "miss.html"
        nohit = self.run_cmd(
            "diagnose", self.ring, "--at", "1", "--text", "<script>&", "--report", miss
        )
        self.assertEqual(only(nohit, "diagnosis_summary")["matches"], 0)
        html = miss.read_text()
        self.assertIn("目标时间超出可见范围", html)
        self.assertIn("可见 TCP 数据中未命中", html)
        self.assertIn("&lt;script&gt;&amp;", html)
        self.assertNotIn("<script", html)
        (self.ring / "bad.pcap").write_bytes(b"x")
        failed = self.base / "bad.html"
        self.run_cmd("diagnose", self.ring, "--id", "12", "--report", failed, fail=True)
        self.assertFalse(failed.exists())

    def test_preserve_interruption_leaves_readable_checkpoint(self):
        before = self.save(4, (0, b"recoverable")).read_bytes()
        args = [
            EXE,
            "preserve",
            self.ring,
            "--from",
            str(BASE - 1),
            "--to",
            str(time.time_ns() + 60 * SEC),
            "--wait",
            "20s",
            "-o",
            self.out,
        ]
        with subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        ) as proc:
            journal = self.out / "journal.ndjson"
            until = time.monotonic() + 5
            while time.monotonic() < until and proc.poll() is None:
                if journal.exists() and '"snapshot"' in journal.read_text():
                    break
                time.sleep(0.01)
            try:
                self.assertIsNone(proc.poll())
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.communicate(timeout=5)
        records = [json.loads(line) for line in journal.read_text().splitlines()]
        p = only(records, "snapshot")["part"]
        self.assertIsNone(p["output_first_frame"])
        self.assertEqual(
            list(exported(self.out / "parts" / p["name"])),
            [(BASE, 1, b"recoverable", 11)],
        )
        self.assertEqual(before, (self.ring / "test.pcap4").read_bytes())
        self.assertFalse((self.out / "fault.pcapng").exists())

    def test_preserve_chronological_strict_and_no_future_wait(self):
        self.save(0, (5000, b"one"))
        self.run_cmd(
            "preserve",
            self.ring,
            "--at",
            str(BASE),
            "--require-coverage",
            "-o",
            self.out,
            fail=True,
        )
        m = json.loads((self.out / "manifest.json").read_text())
        self.assertEqual(m["coverage"]["status"], "both_edges_outside")
        self.assertFalse(m["published"])
        self.assertTrue((self.out / "parts" / m["parts"][0]["name"]).exists())
        self.run_cmd(
            "preserve",
            self.ring,
            "--at",
            str(BASE),
            "--poll",
            "0s",
            "-o",
            self.base / "bad",
            fail=True,
        )
        self.assertFalse((self.base / "bad").exists())
        empty = self.base / "future"
        self.run_cmd(
            "preserve",
            self.ring,
            "--at",
            str(time.time_ns() + 10 * SEC),
            "--before",
            "1s",
            "--wait",
            "0s",
            "-o",
            empty,
            fail=True,
        )
        unavailable = json.loads((empty / "manifest.json").read_text())
        self.assertEqual(
            (
                unavailable["matches"],
                unavailable["sweeps"],
                unavailable["wait_limited"],
            ),
            (0, 1, True),
        )

    def test_cross_slot_reset_missing_handshake(self):
        self.save(4, (-3, tcp(10, b"old")), (-2, tcp(13, flags=4)))
        self.save(0, (1, tcp(13, b"new")))
        r = self.run_cmd("search", self.ring, "--text", "oldnew")
        self.assertEqual(only(r, "search_summary")["matches"], 0)
        ev = self.run_cmd("diagnose", self.ring, "--text", "new")
        self.assertEqual(only(ev, "hit")["tcp_ack"]["state"], "ambiguous")
        self.assertTrue(only(ev, "stream_diagnosis")["ambiguous_seq"])
