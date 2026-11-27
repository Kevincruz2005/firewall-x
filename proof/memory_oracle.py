"""Compare raw snapshots of an independently owned test buffer."""

import argparse
import hashlib
import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path

CHUNK_BYTES = 64 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_MISMATCH_OFFSETS = 32
MAX_CANARY_RANGES = 64


@contextmanager
def open_snapshot(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as snapshot:
        metadata = os.fstat(snapshot.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("snapshots must be regular files")
        yield snapshot, metadata
        after = os.fstat(snapshot.fileno())
        if (metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("snapshot changed during comparison")


def compare_snapshots(before_path, after_path, canary_ranges=()):
    """Compare immutable, equal-sized snapshots using bounded working memory."""
    with open_snapshot(before_path) as (before, before_stat):
        with open_snapshot(after_path) as (after, after_stat):
            size = before_stat.st_size
            if os.path.samestat(before_stat, after_stat):
                raise ValueError("snapshots must be distinct files")
            if size <= 0 or size != after_stat.st_size:
                raise ValueError("snapshots must have the same positive size")
            if size > MAX_SNAPSHOT_BYTES:
                raise ValueError(f"snapshots may be at most {MAX_SNAPSHOT_BYTES} bytes")
            if len(canary_ranges) > MAX_CANARY_RANGES:
                raise ValueError(f"at most {MAX_CANARY_RANGES} canary ranges are supported")

            canaries = []
            previous_end = 0
            for start, end in sorted(canary_ranges):
                if not previous_end <= start < end <= size:
                    raise ValueError("canary ranges must be disjoint and within the snapshot")
                canaries.append({"start": start, "end": end, "changed_bytes": 0})
                previous_end = end

            before_digest = hashlib.sha256()
            after_digest = hashlib.sha256()
            changed_bytes = 0
            mismatch_offsets = []
            canary_index = 0
            for start in range(0, size, CHUNK_BYTES):
                chunk_size = min(CHUNK_BYTES, size - start)
                before_chunk = before.read(chunk_size)
                after_chunk = after.read(chunk_size)
                if len(before_chunk) != chunk_size or len(after_chunk) != chunk_size:
                    raise ValueError("snapshot size changed during comparison")
                before_digest.update(before_chunk)
                after_digest.update(after_chunk)
                if before_chunk == after_chunk:
                    continue
                for offset, (previous, current) in enumerate(
                    zip(before_chunk, after_chunk), start
                ):
                    if previous == current:
                        continue
                    changed_bytes += 1
                    if len(mismatch_offsets) < MAX_MISMATCH_OFFSETS:
                        mismatch_offsets.append(offset)
                    while canary_index < len(canaries) and offset >= canaries[canary_index]["end"]:
                        canary_index += 1
                    if canary_index < len(canaries) and offset >= canaries[canary_index]["start"]:
                        canaries[canary_index]["changed_bytes"] += 1
            if before.read(1) or after.read(1):
                raise ValueError("snapshot size changed during comparison")

    return {
        "size_bytes": size,
        "before_sha256": before_digest.hexdigest(),
        "after_sha256": after_digest.hexdigest(),
        "changed_bytes": changed_bytes,
        "mismatch_offsets": mismatch_offsets,
        "canary_ranges": canaries,
    }


def parse_canary(value):
    try:
        start, end = value.split(":")
        return int(start, 10), int(end, 10)
    except ValueError as error:
        raise argparse.ArgumentTypeError("canary range must be START:END in bytes") from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--expect", required=True, choices=("matching", "changed"))
    parser.add_argument(
        "--canary",
        action="append",
        type=parse_canary,
        default=[],
        metavar="START:END",
        help="half-open, zero-based byte range (repeatable)",
    )
    args = parser.parse_args(argv)

    try:
        result = compare_snapshots(args.before, args.after, args.canary)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    observed = "changed" if result["changed_bytes"] else "matching"
    result.update(expected=args.expect, observed=observed, expectation_met=observed == args.expect)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["expectation_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
