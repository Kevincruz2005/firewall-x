"""Synthetic fixtures for the Phase 0 judge. They exercise the verifier only."""

import json
import tempfile
import unittest
from pathlib import Path

from proof import qnx_phase0_oracle as oracle


PAGES = (0xA000000, 0xA001000, 0xA002000)
TRANSLATED = {"translation_enabled": True, "present": True, "translation_type": 0,
              "second_level_table": 0x7220000, "domain_id": 2, "address_width": 1}
PASS = {"translation_enabled": True, "present": True, "translation_type": 2,
        "second_level_table": 0, "domain_id": 1, "address_width": 1}
GUARD = oracle.DELIVERED


def checkpoint_state():
    """checkpoint -> (context, engine running, target, guard, sentinel)."""
    z = oracle.ZEROS
    return {
        "hazard-attached": (PASS, False, oracle.PREPARED, GUARD, z),
        "hazard-after": (PASS, False, oracle.DELIVERED, GUARD, z),
        "enforced-attached": (TRANSLATED, False, oracle.PREPARED, GUARD, z),
        "mapped-after": (TRANSLATED, False, oracle.DELIVERED, GUARD, z),
        "revoked-before": (TRANSLATED, False, oracle.NEW_OWNER, GUARD, z),
        "revoked-after": (TRANSLATED, False, oracle.NEW_OWNER, GUARD, z),
        "sentinel-after": (TRANSLATED, False, oracle.NEW_OWNER, GUARD, z),
        "guard-after": (TRANSLATED, False, oracle.NEW_OWNER, GUARD, z),
        "protected-dead": (TRANSLATED, True, oracle.PREPARED, GUARD, z),
        "protected-reused": (TRANSLATED, True, oracle.NEW_OWNER, GUARD, z),
        "protected-drained": (TRANSLATED, False, oracle.NEW_OWNER, GUARD, z),
        "control-dead": (TRANSLATED, True, oracle.PREPARED, GUARD, z),
        "control-reused": (TRANSLATED, True, oracle.NEW_OWNER, GUARD, z),
        "control-drained": (TRANSLATED, False, oracle.CORRUPTED, GUARD, z),
        "closed": (PASS, False, oracle.CORRUPTED, GUARD, z),
    }


SERIAL = """FW_P0 os sysname=QNX release=8.0.0 machine=x86pc
FW_P0 reserved_mappings=0
FW_P0 fault name=revoked-write address=0xa000000 flags=0x2 dropped=0
FW_P0 fault name=revoked-read address=0xa000000 flags=0x1 dropped=0
FW_P0 fault name=sentinel-write address=0xa002000 flags=0x2 dropped=0
FW_P0 driver pid=5 submitted=1 killed=SIGKILL
FW_P0 fault name=outstanding-write address=0xa000000 flags=0x2 dropped=0
FW_P0 driver pid=6 submitted=1 killed=SIGKILL
FW_P0 result=complete
"""
TRACE = """vtd_switch_address_space Device 00:01.0 switching address space (iommu enabled=1)
vtd_dmar_fault sid 0x8 fault 5 addr 0xa000020 write 1
vtd_dmar_fault sid 0x8 fault 6 addr 0xa000020 write 0
vtd_dmar_fault sid 0x8 fault 5 addr 0xa002000 write 1
"""


class Phase0JudgeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "pages").mkdir()

    def build(self, change=None, serial=SERIAL, trace=TRACE, drop=None):
        state = checkpoint_state()
        if change:
            change(state)
        lines = []
        for sequence, name in enumerate(oracle.SEQUENCE, 1):
            if name == drop:
                continue
            context, running, *pages = state[name]
            entries = []
            for index, data in enumerate(pages):
                filename = f"pages/{sequence}-{index}.bin"
                (self.root / filename).write_bytes(data)
                entries.append({"address": PAGES[index], "file": filename})
            lines.append(json.dumps({"seq": sequence, "name": name, "context": context,
                                     "engine_running": running, "pages": entries}))
        (self.root / "checkpoints.jsonl").write_text("\n".join(lines) + "\n")
        (self.root / "serial-text.log").write_text(serial)
        (self.root / "vtd.log").write_text(trace)

    def failed(self):
        return [item["check"] for item in oracle.judge(self.root)["checks"] if not item["passed"]]

    def replace(self, name, position, value):
        def change(state):
            record = list(state[name])
            record[position] = value
            state[name] = tuple(record)
        return change

    def test_accepts_a_complete_consistent_run(self):
        self.build()
        self.assertEqual(self.failed(), [])

    def test_one_changed_byte_in_a_revoked_page_fails(self):
        damaged = bytearray(oracle.NEW_OWNER)
        damaged[4095] ^= 1
        self.build(self.replace("protected-drained", 2, bytes(damaged)))
        self.assertEqual(self.failed(), ["revoked page survived the outstanding transfer"])

    def test_pass_through_entry_fails_enforcement(self):
        self.build(self.replace("enforced-attached", 0, PASS))
        self.assertEqual(self.failed(), ["mapping before attach selects translation"])

    def test_transfer_that_finished_before_death_is_not_outstanding(self):
        self.build(self.replace("protected-dead", 1, False))
        self.assertEqual(self.failed(), ["transfer still outstanding after driver death"])

    def test_negative_control_must_show_corruption(self):
        self.build(self.replace("control-drained", 2, oracle.NEW_OWNER))
        self.assertEqual(self.failed(), ["negative control: reused page was corrupted"])

    def test_missing_or_dropped_fault_records_fail(self):
        self.build(serial=SERIAL.replace("name=revoked-read address=0xa000000 flags=0x1 dropped=0",
                                         "name=revoked-read address=0xa000000 flags=0x1 dropped=1"))
        self.assertEqual(self.failed(), ["SMMUMAN record revoked-read"])
        self.build(trace=TRACE.replace("addr 0xa002000", "addr 0xb002000"))
        self.assertEqual(self.failed(), ["emulator faulted the sentinel write"])

    def test_closed_state_accepts_either_uncontained_form_only(self):
        self.build(self.replace("closed", 0, dict(PASS, translation_enabled=False)))
        self.assertEqual(self.failed(), [])
        self.build(self.replace("closed", 0, TRANSLATED))
        self.assertEqual(self.failed(), ["destroying the object leaves the device uncontained"])

    def test_rejects_missing_checkpoint_and_short_page(self):
        self.build(drop="closed")
        with self.assertRaises(ValueError):
            oracle.judge(self.root)
        self.build(self.replace("mapped-after", 2, bytes(100)))
        with self.assertRaises(ValueError):
            oracle.judge(self.root)


if __name__ == "__main__":
    unittest.main()
