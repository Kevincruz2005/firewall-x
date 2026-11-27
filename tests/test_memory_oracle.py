import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from proof.memory_oracle import (
    CHUNK_BYTES,
    MAX_MISMATCH_OFFSETS,
    MAX_SNAPSHOT_BYTES,
    compare_snapshots,
)

ORACLE = Path(__file__).resolve().parents[1] / "proof" / "memory_oracle.py"


class MemoryOracleTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.before = Path(directory.name) / "before.bin"
        self.after = Path(directory.name) / "after.bin"

    def run_oracle(self, expected, *args):
        return subprocess.run(
            [sys.executable, str(ORACLE), str(self.before), str(self.after),
             "--expect", expected, *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_equal_snapshots(self):
        data = b"\x00canary\xff"
        self.before.write_bytes(data)
        self.after.write_bytes(data)
        process = self.run_oracle("matching", "--canary", "1:7")
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads(process.stdout)
        self.assertTrue(result["expectation_met"])
        self.assertEqual(result["changed_bytes"], 0)
        self.assertEqual(result["mismatch_offsets"], [])
        self.assertEqual(result["before_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["before_sha256"], result["after_sha256"])
        self.assertEqual(result["canary_ranges"], [{"start": 1, "end": 7, "changed_bytes": 0}])

    def test_detects_payload_and_canary_changes_across_chunks(self):
        data = bytes(CHUNK_BYTES + 3)
        changed = bytearray(data)
        for offset in (0, CHUNK_BYTES - 1, CHUNK_BYTES, CHUNK_BYTES + 2):
            changed[offset] = 1
        self.before.write_bytes(data)
        self.after.write_bytes(changed)
        flags = ("--canary", f"{CHUNK_BYTES - 1}:{CHUNK_BYTES + 1}")
        process = self.run_oracle("changed", *flags)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads(process.stdout)
        self.assertEqual(result["changed_bytes"], 4)
        self.assertEqual(result["mismatch_offsets"], [0, CHUNK_BYTES - 1, CHUNK_BYTES, CHUNK_BYTES + 2])
        self.assertEqual(result["canary_ranges"][0]["changed_bytes"], 2)
        self.assertEqual(result["after_sha256"], hashlib.sha256(changed).hexdigest())
        process = self.run_oracle("matching", *flags)
        self.assertEqual(process.returncode, 1, process.stderr)
        self.assertFalse(json.loads(process.stdout)["expectation_met"])

    def test_mismatch_offsets_are_bounded_but_counts_are_exact(self):
        count = MAX_MISMATCH_OFFSETS + 10
        self.before.write_bytes(bytes(count))
        self.after.write_bytes(b"\x01" * count)
        result = compare_snapshots(self.before, self.after, [(count - 1, count)])
        self.assertEqual(result["changed_bytes"], count)
        self.assertEqual(result["mismatch_offsets"], list(range(MAX_MISMATCH_OFFSETS)))
        self.assertEqual(result["canary_ranges"][0]["changed_bytes"], 1)

    def test_invalid_size_and_ranges_exit_distinctly(self):
        self.before.write_bytes(b"abc")
        self.after.write_bytes(b"ab")
        process = self.run_oracle("matching")
        self.assertEqual(process.returncode, 2)
        self.assertIn("same positive size", process.stderr)

        self.after.write_bytes(b"abc")
        for ranges in (("1:4",), ("0:2", "1:3"), ("2:2",), ("invalid",)):
            with self.subTest(ranges=ranges):
                flags = [argument for value in ranges for argument in ("--canary", value)]
                process = self.run_oracle("matching", *flags)
                self.assertEqual(process.returncode, 2)
                self.assertEqual(process.stdout, "")

    def test_distinct_files_and_size_cap(self):
        self.before.write_bytes(b"test")
        self.after.hardlink_to(self.before)
        with self.assertRaisesRegex(ValueError, "distinct files"):
            compare_snapshots(self.before, self.after)

        self.after.unlink()
        for path in (self.before, self.after):
            with path.open("wb") as handle:
                handle.truncate(MAX_SNAPSHOT_BYTES + 1)
        with self.assertRaisesRegex(ValueError, "at most"):
            compare_snapshots(self.before, self.after)


if __name__ == "__main__":
    unittest.main()
