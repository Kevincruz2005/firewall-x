"""Host-only tests: the combined judge adds the policy and guardian checks and fails on each."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from proof import qnx_combined_oracle as oracle

LINES = [
    "FW_TEST secpol_push=0",
    "FW_TEST secpol_second_push=1",
    "FW_TEST guarded_supervisor=1",
    "FW_GUARD watching pid=20488 device=1234:11e8:0 bdf=0x8 deadline_ms=1000",
    "FW secpol self=fw_supervisor_t self_id=1 driver_type=fw_driver_t driver_type_id=2",
    "FW_DRV ready generation=1",
    "FW driver_type generation=1 type_id=2",
    'FW_GUARD cleared attempts=1 attach_us=535 write_us=655 command_before=0x0103 '
    'command_after=0x0103 error="OK"',
    "FW_GUARD owner_ended pid=20488 status=0 detached=0 cleared=1",
]


def passing(*_):
    return {"passed": True, "checks": [{"name": "base", "passed": True}], "measurements": {}}


class Combined(unittest.TestCase):
    def judge(self, lines, kind="irq"):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "serial-text.log").write_text("\n".join(lines) + "\n")
            with mock.patch.object(oracle.irq_oracle, "judge", passing), \
                 mock.patch.object(oracle.matrix_oracle, "judge", passing):
                return oracle.judge({"kind": kind}, directory)

    def failed(self, lines):
        verdict = self.judge(lines)
        self.assertFalse(verdict["passed"])
        return [check["name"] for check in verdict["checks"] if not check["passed"]]

    def test_passes_with_every_line(self):
        for kind in ("irq", "supervisor-death-guarded"):
            self.assertTrue(self.judge(LINES, kind)["passed"])

    def test_base_failure_is_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "serial-text.log").write_text("\n".join(LINES) + "\n")
            failing = lambda *_: {"passed": False, "checks": [], "measurements": {}}
            with mock.patch.object(oracle.irq_oracle, "judge", failing):
                self.assertFalse(oracle.judge({"kind": "irq"}, directory)["passed"])

    def test_rejects_a_policy_that_was_not_pushed(self):
        self.assertIn("policy-pushed", self.failed([l for l in LINES if "secpol_push=0" not in l]))

    def test_rejects_a_replaceable_policy(self):
        lines = [l.replace("second_push=1", "second_push=0") for l in LINES]
        self.assertIn("policy-not-replaceable", self.failed(lines))

    def test_rejects_an_untyped_supervisor(self):
        lines = [l for l in LINES if not l.startswith("FW secpol")]
        self.assertIn("supervisor-ran-as-its-type", self.failed(lines))

    def test_rejects_a_driver_without_its_type(self):
        lines = [l for l in LINES if not l.startswith("FW driver_type")]
        self.assertIn("every-driver-generation-had-the-driver-type", self.failed(lines))

    def test_rejects_a_supervisor_without_the_guardian(self):
        lines = [l for l in LINES if "watching" not in l]
        self.assertIn("supervisor-started-under-the-guardian", self.failed(lines))

    def test_rejects_bus_mastering_left_on(self):
        lines = [l.replace("cleared=1", "cleared=0") for l in LINES]
        self.assertIn("bus-mastering-off-after-the-supervisor-ended", self.failed(lines))


if __name__ == "__main__":
    unittest.main()
