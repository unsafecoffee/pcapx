"""Drive tcpdump through a pipe. Pause only our test child to force a precise race."""

import json
import os
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from test_cli import EXE, classic, only, rows
from test_time import BASE, SEC, TCPDUMP, exported, ring_frames


@unittest.skipUnless(
    TCPDUMP
    and sys.platform.startswith("linux")
    and not os.getenv("PCAPX_TEST_WINDOWS"),
    "requires Linux tcpdump stdin streaming",
)
class LiveRotation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ring = self.root / "ring"
        self.ring.mkdir()
        self.cmd = [EXE, "--cache-dir", self.root / "cache", "--json"]
        self.writer = None

    def start_writer(self, buffered=False):
        self.writer = subprocess.Popen(
            [
                TCPDUMP,
                "-n",
                *([] if buffered else ["-U"]),
                "-r",
                "-",
                "-C",
                "4",
                "-W",
                "5",
                "-w",
                self.ring / "slot.pcap",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(self.shutdown)
        self.writer.stdin.write(classic([]))
        self.sent = 0

    def shutdown(self):
        p = self.writer
        try:
            if p.poll() is None:
                p.stdin.close()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.terminate()
                p.wait(timeout=5)
            self.assertEqual(p.returncode, 0, p.stderr.read().decode())
        finally:
            p.stderr.close()
            p.stdin.close()

    def feed(self, count):
        if self.writer is None:
            self.start_writer()
        self.writer.stdin.writelines(ring_frames(self.sent, count))
        self.writer.stdin.flush()
        self.sent += count
        # -U flushes each packet. Check its unique serial, not just the
        # file size; a full slot has the same name and length every turn.
        name = self.ring / f"slot.pcap{(self.sent - 1) // 4000 % 5}"
        size = 24 + ((self.sent - 1) % 4000 + 1) * 1000
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if name.exists() and name.stat().st_size == size:
                with name.open("rb") as fp:
                    fp.seek(size - 8)
                    if fp.read() == struct.pack("!Q", self.sent - 1):
                        return
            time.sleep(0.001)
        self.fail(f"tcpdump did not finish writing record {self.sent - 1}")

    def query(self, *args):
        proc = subprocess.run(
            [*self.cmd, *args], capture_output=True, text=True, timeout=30, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(line) for line in proc.stdout.splitlines()]

    def race(self, out, action):
        # Wait for export to start so the input inventory is guaranteed
        # complete. This needs no test hooks or sleeps in the program.
        with subprocess.Popen(
            [
                *self.cmd,
                "slice",
                self.ring,
                "--from",
                str(BASE),
                "--to",
                str(BASE + self.sent * 10**6),
                "--allow-partial",
                "-o",
                out,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as p:
            deadline = time.monotonic() + 10
            while p.poll() is None and time.monotonic() < deadline:
                try:
                    if any(
                        f.stat().st_size > 0 for f in self.root.glob(".pcapx-slice-*")
                    ):
                        break
                except FileNotFoundError:
                    continue
            else:
                self.fail(
                    "slice finished before the test could exercise a concurrent write"
                )
            p.send_signal(signal.SIGSTOP)
            try:
                _, status = os.waitpid(p.pid, os.WUNTRACED)
                self.assertTrue(os.WIFSTOPPED(status))
                action()
            finally:
                p.send_signal(signal.SIGCONT)
            stdout, stderr = p.communicate(timeout=30)
            self.assertNotIn("panicked", stderr)
            self.assertEqual(list(self.root.glob(".pcapx-slice-*")), [])
            return p.returncode, stdout, stderr

    def test_preserve_while_tcpdump_reuses_slot_zero(self):
        self.feed(18000)
        dest = self.root / "rescued"
        args = [
            *self.cmd,
            "preserve",
            self.ring,
            "--from",
            str(BASE),
            "--to",
            str(time.time_ns() + 60 * SEC),
            "--poll",
            "400ms",
            "--wait",
            "3s",
            "-o",
            dest,
        ]
        with subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        ) as proc:
            deadline = time.monotonic() + 2.5
            parts = dest / "parts"
            while (
                len(list(parts.glob("*.pcapng"))) < 5
                and time.monotonic() < deadline
                and proc.poll() is None
            ):
                time.sleep(0.002)
            self.assertEqual(len(list(parts.glob("*.pcapng"))), 5)
            self.assertIsNone(proc.poll())
            self.feed(6000)
            stdout, stderr = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, stderr)
        s = only([json.loads(line) for line in stdout.splitlines()], "preserve_summary")
        self.assertEqual(
            (s["matches"], s["rotations"], s["partial"]), (24000, 1, False)
        )
        self.assertEqual(
            [
                struct.unpack("!Q", frame[2][-8:])[0]
                for frame in exported(dest / "fault.pcapng")
            ],
            list(range(24000)),
        )
        gone = self.query(
            "locate", self.ring, "--from", str(BASE), "--to", str(BASE + 4 * SEC)
        )
        self.assertEqual(only(gone, "time_summary")["matches"], 0)

    def test_raw_search_holds_results_until_sweep_verified(self):
        self.feed(18000)
        self.query("timeline", self.ring)
        pattern = "x" * 922
        # Enough rows to spill the bounded output buffer. Observe only
        # descriptors belonging to our own test child, then force rollover.
        args = [
            *self.cmd,
            "search",
            self.ring,
            "--raw",
            "--text",
            pattern,
            "--limit",
            "18000",
        ]
        with (
            tempfile.TemporaryFile() as capture,
            subprocess.Popen(args, stdout=capture, stderr=subprocess.PIPE) as proc,
        ):
            fds = Path(f"/proc/{proc.pid}/fd")
            deadline = time.monotonic() + 10
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    stats = [p.stat() for p in fds.iterdir()]
                    if any(s.st_nlink == 0 and s.st_size > 262144 for s in stats):
                        break
                except FileNotFoundError:
                    continue
            else:
                self.fail("could not exercise the pending result buffer")
            proc.send_signal(signal.SIGSTOP)
            try:
                _, status = os.waitpid(proc.pid, os.WUNTRACED)
                self.assertTrue(os.WIFSTOPPED(status))
                self.feed(6000)
            finally:
                proc.send_signal(signal.SIGCONT)
            _, stderr = proc.communicate(timeout=30)
            self.assertNotEqual(proc.returncode, 0, stderr)
            self.assertIn(b"changed", stderr)
            self.assertEqual(os.fstat(capture.fileno()).st_size, 0)
        verified = self.query(
            "search", self.ring, "--raw", "--text", pattern, "--limit", "500"
        )
        self.assertEqual(len(rows(verified, "hit")), 500)
        self.assertEqual(only(verified, "search_summary")["matches"], 20000)

    def test_buffered_output_ends_inside_a_record(self):
        self.start_writer(buffered=True)
        self.writer.stdin.writelines(ring_frames(0, 2000))
        self.writer.stdin.flush()
        path = self.ring / "slot.pcap0"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if path.exists() and path.stat().st_size >= 2_000_024 - 4096:
                break
            time.sleep(0.001)
        size = path.stat().st_size
        visible, tail = divmod(size - 24, 1000)
        self.assertGreater(tail, 0)
        self.assertGreater(visible, 1900)
        t = only(self.query("timeline", self.ring), "time_file")
        self.assertEqual((t["status"], t["frames"]), ("INCOMPLETE_TAIL", visible))
        dest = self.root / "prefix.pcapng"
        s = only(
            self.query(
                "slice", self.ring, "--at", str(BASE), "--allow-partial", "-o", dest
            ),
            "time_summary",
        )
        self.assertEqual((s["partial"], s["matches"]), (True, visible))
        self.assertEqual(
            [struct.unpack("!Q", row[2][-8:])[0] for row in exported(dest)],
            list(range(visible)),
        )
        self.writer.stdin.close()
        self.writer.wait(timeout=10)
        t = only(self.query("timeline", self.ring), "time_file")
        self.assertEqual((t["status"], t["frames"]), ("OK", 2000))

    def test_same_edges_growing_file_changed_in_middle(self):
        self.feed(18000)
        self.query("timeline", self.ring)

        def change():
            # Keep the original first and last 256 bytes and global extrema.
            # A changed interior timestamp invalidates the entire old prefix.
            with (self.ring / "slot.pcap4").open("r+b") as file:
                file.seek(24 + 1000 * 100 + 4)
                file.write(struct.pack("<I", 100001))
            self.feed(1000)

        target = self.root / "mixed.pcapng"
        rc, _, stderr = self.race(target, change)
        self.assertNotEqual(rc, 0)
        self.assertIn("changed", stderr)
        self.assertFalse(target.exists())

    def test_same_headers_changed_payload_while_growing(self):
        self.feed(18000)
        self.query("timeline", self.ring)

        def change():
            # Change an already exported byte without altering timestamps,
            # lengths, first/last samples or the subsequent append.
            with (self.ring / "slot.pcap0").open("r+b") as f:
                f.seek(24 + 1000 * 100 + 150)
                f.write(b"z")
                f.seek(0, os.SEEK_END)
                f.writelines(ring_frames(20000, 1))

        target = self.root / "changed-bytes.pcapng"
        rc, _, stderr = self.race(target, change)
        self.assertNotEqual(rc, 0, stderr)
        self.assertIn("changed", stderr)
        self.assertFalse(target.exists())

    def test_destination_created_during_query(self):
        self.feed(18000)
        target = self.root / "taken.pcapng"
        rc, _, stderr = self.race(target, lambda: target.write_bytes(b"protected"))
        self.assertNotEqual(rc, 0)
        self.assertIn("without overwriting", stderr)
        self.assertEqual(target.read_bytes(), b"protected")

    def test_append_then_rewrite_during_export(self):
        self.feed(18000)
        self.assertEqual(
            only(self.query("timeline", self.ring), "time_summary")["matches"], 18000
        )
        bounded = self.root / "bounded.pcapng"
        rc, stdout, stderr = self.race(bounded, lambda: self.feed(1000))
        self.assertEqual(rc, 0, stderr)
        summary = only([json.loads(s) for s in stdout.splitlines()], "time_summary")
        self.assertEqual((summary["growing"], summary["matches"]), (1, 18000))
        for n, (ts, _, data, _) in enumerate(exported(bounded)):
            self.assertEqual(ts, BASE + n * 10**6)
            self.assertEqual(struct.unpack("!Q", data[-8:])[0], n)
        self.assertEqual(n, 17999)
        after = only(self.query("timeline", self.ring), "time_summary")
        self.assertEqual(
            (after["scanned"], after["reused"], after["matches"]), (1, 4, 19000)
        )
        slot = self.ring / "slot.pcap0"
        old = slot.stat()
        target = self.root / "stale.pcapng"
        rc, _, stderr = self.race(target, lambda: self.feed(5000))
        self.assertNotEqual(rc, 0)
        self.assertIn("changed", stderr)
        self.assertFalse(target.exists())
        fresh = slot.stat()
        self.assertEqual((fresh.st_ino, fresh.st_size), (old.st_ino, old.st_size))
        after = self.query("timeline", self.ring)
        self.assertEqual(
            [Path(row["path"]).name[-1] for row in rows(after, "time_file")],
            list("12340"),
        )
        self.assertEqual(only(after, "time_summary")["reused"], 3)
        gone = self.query(
            "locate", self.ring, "--from", str(BASE), "--to", str(BASE + 4 * SEC)
        )
        self.assertEqual(only(gone, "time_summary")["matches"], 0)
        current = self.query(
            "locate",
            self.ring,
            "--at",
            str(BASE + 20 * SEC),
            "--before",
            "100ms",
            "--after",
            "100ms",
        )
        self.assertEqual([r["matches"] for r in rows(current, "time_file")], [100, 100])


if __name__ == "__main__":
    unittest.main()
