import tempfile
import unittest
from pathlib import Path

from proof.qnx_phase0_oracle import read_snapshots, verify


class QnxPhase0OracleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.before = b"\x5a" * 32 + bytes(64) + b"\x5a" * 4000
        self.after = b"\x5a" * 32 + bytes(range(1, 65)) + b"\x5a" * 4000

    def write_records(self, records):
        path = self.root / "serial-text.log"
        path.write_text("".join(
            f"QNX_PHASE0_SNAPSHOT {label} {payload.hex()}\n"
            for label, payload in records
        ))
        return path

    def test_checks_full_page_and_detects_payload_or_canary_damage(self):
        self.write_records((("mapped-before", self.before), ("mapped-after", self.after)))
        self.assertTrue(all(r["changed_bytes"] == 0 for r in verify(self.root).values()))
        for offset in (0, 32, 4095):
            with self.subTest(offset=offset):
                damaged = bytearray(self.after)
                damaged[offset] ^= 1
                self.write_records((("mapped-before", self.before), ("mapped-after", damaged)))
                result = verify(self.root)["mapped-after"]
                self.assertEqual(result["changed_bytes"], 1)
                self.assertEqual(result["mismatch_offsets"], [offset])

    def test_rejects_missing_duplicate_reordered_or_truncated_snapshots(self):
        before = ("mapped-before", self.before)
        after = ("mapped-after", self.after)
        for records in ((before,), (before, before, after), (after, before),
                        (before, ("mapped-after", self.after[:-1]))):
            with self.subTest(labels=[label for label, _ in records]):
                with self.assertRaises(ValueError):
                    read_snapshots(self.write_records(records))
