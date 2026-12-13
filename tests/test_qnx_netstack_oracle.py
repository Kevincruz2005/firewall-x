"""Host-only tests: the stock network stack judge rejects each violation."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from proof import qnx_netstack_oracle as oracle
from proof.qnx_wire import frame

BUFFERS = [0x100000 + 0x800 * index for index in range(8)]
TRANSLATED = {"translation_enabled": True, "present": True, "translation_type": 0,
              "second_level_table": 0x5000, "address_width": 1, "domain_id": 2}
PASS_THROUGH = {"translation_enabled": False, "present": True, "translation_type": 2,
                "second_level_table": 0, "address_width": 1, "domain_id": 1}
RCTL = 0x4048002  # enabled, 2048-byte buffers


def found(number, address):
    return {"number": number, "address": address, "bytes": frame(number).hex()}


def card(bus_master):
    return {"vendor": 0x8086, "device": 0x100E, "command": 0x107 if bus_master else 0x103,
            "bus_master": bus_master}


def looks(mode):
    ready = {"name": "ready", "frames_sent": 6, "devfn": 16, "pci": card(True),
             "registers": {"RCTL": RCTL, "RDBAL": 0x2000, "RDBAH": 0, "RDLEN": 128,
                           "RDH": 5, "RDT": 8},
             "ring": 0x2000, "buffers": BUFFERS + [0], "context": TRANSLATED,
             "frames": [found(n, BUFFERS[n - 1]) for n in range(1, 6)]}
    marker = {"name": "marker", "frames_sent": 6}
    killed = copy.deepcopy(ready)
    killed.update(name="killed", frames_sent=10, context=PASS_THROUGH,
                  pci=card(mode == "unguarded"))
    if mode == "unguarded":
        killed["frames"] += [found(7, BUFFERS[6]), found(8, BUFFERS[7])]
        killed["registers"]["RDH"] = 7
    return {"ready": ready, "marker": marker, "killed": killed}


def serial(mode):
    lines = ['FW_NET slog qnx.smmu="1"', "FW_NET slog Connected to smmuman",
             "FW_NET slog em0: added to devs-em.so", "FW_NET attach_wait_s=9",
             "FW_NET stack_processes=0"]
    if mode == "guarded":
        lines += ["FW_GUARD watching pid=32779 device=8086:100e:0 bdf=0x10 deadline_ms=1000",
                  "FW_GUARD owner_detached pid=32779 status=0 following",
                  'FW_GUARD cleared attempts=1 attach_us=400 write_us=700 '
                  'command_before=0x0107 command_after=0x0103 error="OK"']
    return lines


class Judge(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def judge(self, mode, records, lines, claimed=None):
        run = Path(self.directory.name) / f"{mode}-{len(list(Path(self.directory.name).iterdir()))}"
        run.mkdir()
        (run / "mode").write_text(mode + "\n", encoding="ascii")
        (run / "serial-text.log").write_text("\n".join(lines) + "\n", encoding="ascii")
        (run / "checkpoints.jsonl").write_text(
            "".join(json.dumps(records[name]) + "\n" for name in ("ready", "marker", "killed")
                    if name in records), encoding="ascii")
        return oracle.judge(run, claimed=claimed)

    def assert_rejected(self, mode, change, check):
        records, lines = looks(mode), serial(mode)
        change(records, lines)
        verdict = self.judge(mode, records, lines)
        self.assertFalse(verdict["passed"])
        failed = [item["name"] for item in verdict["checks"] if not item["passed"]]
        self.assertIn(check, failed)

    def test_both_modes_pass_as_recorded_and_fail_as_the_other(self):
        for mode, other in (("guarded", "unguarded"), ("unguarded", "guarded")):
            self.assertTrue(self.judge(mode, looks(mode), serial(mode))["passed"], mode)
            self.assertFalse(self.judge(mode, looks(mode), serial(mode), claimed=other)["passed"])

    def test_guarded_rejects_a_later_frame_anywhere(self):
        def change(records, _):
            records["killed"]["frames"].append(found(9, 0x7000000))
        self.assert_rejected("guarded", change, "no-later-frame-anywhere-in-memory")

    def test_guarded_rejects_bus_mastering_left_on(self):
        def change(records, _):
            records["killed"]["pci"] = card(True)
        self.assert_rejected("guarded", change, "bus-master-cleared-after-death")

    def test_guarded_rejects_a_guardian_that_did_not_follow(self):
        def change(_, lines):
            lines.remove("FW_GUARD owner_detached pid=32779 status=0 following")
        self.assert_rejected("guarded", change, "guardian-followed-the-stack")

    def test_unguarded_requires_a_landing_inside_posted_buffers(self):
        def change(records, _):
            for item in records["killed"]["frames"]:
                if item["number"] > 6:
                    item["address"] = 0x7000000
        self.assert_rejected("unguarded", change, "later-frames-landed-in-the-dead-stacks-buffers")

    def test_rejects_a_ring_that_does_not_hold_the_received_frames(self):
        def change(records, _):
            records["ready"]["frames"][0]["address"] = 0x7000000
        self.assert_rejected("guarded", change, "ring-holds-the-received-frames")

    def test_rejects_too_few_frames_after_the_kill(self):
        def change(records, _):
            records["killed"]["frames_sent"] = 8
        self.assert_rejected("guarded", change, "frames-kept-arriving-after-the-kill")

    def test_rejects_a_receiver_that_was_stopped(self):
        def change(records, _):
            records["killed"]["registers"]["RCTL"] = RCTL & ~oracle.RCTL_ENABLE
        self.assert_rejected("guarded", change, "receiver-still-enabled-with-free-descriptors")

    def test_rejects_a_full_ring(self):
        def change(records, _):
            records["killed"]["registers"]["RDH"] = records["killed"]["registers"]["RDT"]
        self.assert_rejected("guarded", change, "receiver-still-enabled-with-free-descriptors")

    def test_rejects_a_card_still_translated_after_the_kill(self):
        def change(records, _):
            records["killed"]["context"] = TRANSLATED
        self.assert_rejected("guarded", change, "iommu-no-longer-restricts-the-card")

    def test_rejects_a_stack_that_was_not_behind_the_iommu(self):
        def change(records, _):
            records["ready"]["context"] = PASS_THROUGH
        self.assert_rejected("unguarded", change, "stack-received-through-the-iommu")

    def test_rejects_altered_frame_bytes(self):
        def change(records, _):
            records["killed"]["frames"][-1]["bytes"] = frame(99).hex()
        self.assert_rejected("unguarded", change, "frames-are-the-hosts")

    def test_rejects_a_stack_without_smmuman(self):
        def change(_, lines):
            lines.remove("FW_NET slog Connected to smmuman")
        self.assert_rejected("guarded", change, "stock-stack-started-with-smmuman")

    def test_rejects_a_stack_still_running(self):
        def change(_, lines):
            lines.remove("FW_NET stack_processes=0")
        self.assert_rejected("unguarded", change, "stack-gone-before-the-second-look")

    def test_rejects_a_missing_look(self):
        def change(records, _):
            del records["killed"]
        self.assert_rejected("guarded", change, "looks-recorded")

    def test_buffer_size_follows_rctl(self):
        self.assertEqual(oracle.buffer_bytes(RCTL), 2048)
        self.assertEqual(oracle.buffer_bytes(RCTL | 3 << 16 | 1 << 25), 4096)


if __name__ == "__main__":
    unittest.main()
