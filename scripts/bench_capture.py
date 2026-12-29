"""Generate repeatable offline benchmark inputs. No network or extra packages."""

import argparse
import random
import struct
from pathlib import Path

MARKER = bytes.fromhex("feedfacecafef00d")
ISN = 0xFFFFE000
CYCLE = 65536


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file", type=Path)
    p.add_argument(
        "--mib", type=int, default=256, help="total TCP data, excluding headers"
    )
    p.add_argument("--flows", type=int, default=1)
    p.add_argument("--segment", type=int, default=1460)
    args = p.parse_args()
    if not (1 <= args.flows <= 50000 and 1 <= args.segment <= 65495 and args.mib > 0):
        p.error("invalid size, flow count, or TCP segment length")
    total = args.mib << 20
    if total % (args.flows * CYCLE):
        p.error("each flow must have a whole number of 64 KiB cycles")
    # Start a marker at offset 1456 so a normal MTU splits some occurrences.
    rng = random.Random(2026)
    block = rng.randbytes(1456) + MARKER + rng.randbytes(CYCLE - 1456 - len(MARKER))
    assert block.count(MARKER) == 1
    block *= 2
    eth = bytes.fromhex("0200000000020200000000010800")
    frame = struct.Struct("<IIII")
    ip = struct.Struct("!BBHHHBBHII")
    tcp = struct.Struct("!HHIIBBHHH")
    n = 0
    with args.file.open("xb", buffering=4 << 20) as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for off in offsets(total // args.flows, args.segment):
            size = min(total // args.flows - off, args.segment) if off >= 0 else 0
            data = block[off % CYCLE : off % CYCLE + size]
            iph = eth + ip.pack(
                69, 0, 40 + size, 0, 0, 64, 6, 0, 0x0A000001, 0x0A000002
            )
            for flow in range(args.flows):
                seq = (ISN + 1 + off + flow * 137) & 0xFFFFFFFF
                h = tcp.pack(
                    10000 + flow, 2049, seq, 0, 80, 2 if off < 0 else 24, 32768, 0, 0
                )
                f.write(
                    frame.pack(
                        1700000000 + n // 1000000, n % 1000000, 54 + size, 54 + size
                    )
                    + iph
                    + h
                    + data
                )
                n += 1
    print(
        f"{args.file}: size={args.file.stat().st_size} frames={n} TCP_bytes={total} "
        f"expected_stream_matches={total // CYCLE} --hex {MARKER.hex()}"
    )


def offsets(size, segment):
    yield -1  # SYN
    yield from range(0, size, segment)


if __name__ == "__main__":
    main()
