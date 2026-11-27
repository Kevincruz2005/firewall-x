"""Independently verify the mapped EDU round-trip from private serial snapshots."""

import argparse
import json
import re
from pathlib import Path

from proof.memory_oracle import compare_snapshots


PAGE_BYTES = 4096
PAYLOAD_START = 32
PAYLOAD_END = 96
CANARIES = ((0, PAYLOAD_START), (PAYLOAD_END, PAGE_BYTES))
PREFIX = "QNX_PHASE0_SNAPSHOT "
SNAPSHOT = re.compile(r"(mapped-before|mapped-after) ([0-9a-f]{8192})\n")


def read_snapshots(serial_path):
    snapshots = {}
    with serial_path.open(encoding="ascii", errors="replace") as serial:
        for line in serial:
            if not line.startswith(PREFIX):
                continue
            match = SNAPSHOT.fullmatch(line[len(PREFIX):])
            if match is None:
                raise ValueError("invalid mapped DMA snapshot record")
            label, payload = match.groups()
            if label in snapshots:
                raise ValueError(f"duplicate {label} snapshot")
            snapshots[label] = bytes.fromhex(payload)
    if tuple(snapshots) != ("mapped-before", "mapped-after"):
        raise ValueError("expected exactly one mapped-before followed by one mapped-after snapshot")
    return snapshots


def verify(run_dir):
    snapshots = read_snapshots(run_dir / "serial-text.log")
    template = bytearray([0x5A] * PAGE_BYTES)
    template[PAYLOAD_START:PAYLOAD_END] = bytes(PAYLOAD_END - PAYLOAD_START)
    expected_before = bytes(template)
    template[PAYLOAD_START:PAYLOAD_END] = bytes(range(1, 65))

    results = {}
    for label, expected in zip(snapshots, (expected_before, template)):
        observed_path = run_dir / f"{label}.bin"
        expected_path = run_dir / f"{label}-expected.bin"
        observed_path.write_bytes(snapshots[label])
        expected_path.write_bytes(expected)
        results[label] = compare_snapshots(expected_path, observed_path, CANARIES)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    try:
        comparisons = verify(args.run_dir)
    except (OSError, ValueError) as error:
        print(json.dumps({"passed": False, "error": str(error)}, sort_keys=True))
        return 1
    passed = all(result["changed_bytes"] == 0 for result in comparisons.values())
    print(json.dumps({"passed": passed, "comparisons": comparisons}, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
