"""The interrupt judge must reject each violation it is meant to catch."""

import copy
import re
import unittest

from proof import qnx_irq, qnx_irq_oracle as oracle
from proof.qnx_harness import MSI_WRITE
from proof.qnx_matrix_oracle import Verdict

CYCLES = 3
GENERATIONS = CYCLES + 1


class FakeRun:
    """The parts of a recorded run that the interrupt checks read."""

    def __init__(self, protected):
        self.lines, self.order, self.checkpoints = [], [], {}
        sent = 0
        for g in range(1, GENERATIONS + 1):
            stale = 0 if protected or g == 1 else 1
            self.add(f"admitted-g{g}", sent)
            sent += stale
            self.add(f"verify-g{g}", sent)
            self.lines.append(f"FW_DRV irq_early generation={g} count={stale}")
            if stale:
                self.lines.append(f"FW irq_delivered generation={g} submitter={g - 1}")
            for _ in range(oracle.PER_GENERATION):
                sent += 1
                self.lines += [f"FW_DRV irq_completion generation={g}",
                               f"FW irq_delivered generation={g} submitter={g}"]
            self.add(f"done-g{g}", sent)
            if protected:
                self.lines.append(f"FW irq_retired generation={g} masked=1 "
                                  f"pending={int(g < GENERATIONS)}")

    def add(self, name, sent):
        self.order.append(name)
        self.checkpoints[name] = {"interrupt": {"status": 0, "msi_enabled": True,
                                                "intx_disabled": True, "msi_writes": sent}}

    def find(self, pattern):
        compiled = re.compile(pattern)
        return [m.groups() for m in map(compiled.fullmatch, self.lines) if m]


def failed(run, policy):
    verdict = Verdict()
    oracle.interrupt_checks(run, {"policy": policy, "cycles": CYCLES}, verdict)
    return [check["name"] for check in verdict.checks if not check["passed"]]


def swap(run, old, new):
    run.lines = [new if line == old else line for line in run.lines]
    return run


class InterruptOracleTest(unittest.TestCase):
    def test_accepts_both_expected_runs(self):
        self.assertEqual(failed(FakeRun(True), "firewall"), [])
        self.assertEqual(failed(FakeRun(False), "unsafe"), [])

    def test_rejects_a_stale_interrupt_under_the_protected_policy(self):
        names = failed(FakeRun(False), "firewall")
        self.assertIn("no-replacement-was-told-of-a-completion-it-did-not-submit", names)
        self.assertIn("dead-generations-sent-no-interrupt", names)
        self.assertIn("masked-and-acknowledged-at-every-retirement", names)

    def test_rejects_each_single_violation(self):
        clean = FakeRun(True)

        def altered(name, key, value):
            run = copy.deepcopy(clean)
            run.checkpoints[name]["interrupt"][key] = value
            return failed(run, "firewall")

        self.assertIn("msi-enabled-and-intx-disabled-at-every-checkpoint",
                      altered("verify-g2", "intx_disabled", False))
        self.assertIn("msi-enabled-and-intx-disabled-at-every-checkpoint",
                      altered("verify-g2", "msi_enabled", False))
        self.assertIn("replacement-found-no-interrupt-pending",
                      altered("admitted-g2", "status", 0x100))
        self.assertIn("dead-generations-sent-no-interrupt",
                      altered(f"done-g{GENERATIONS}", "msi_writes", 2 * GENERATIONS + 1))
        lost = swap(copy.deepcopy(clean), "FW_DRV irq_completion generation=2", "")
        self.assertIn("every-generation-waited-on-its-own-completions", failed(lost, "firewall"))
        crossed = swap(copy.deepcopy(clean), "FW irq_delivered generation=2 submitter=2",
                       "FW irq_delivered generation=2 submitter=1")
        self.assertIn("no-replacement-was-told-of-a-completion-it-did-not-submit",
                      failed(crossed, "firewall"))

    def test_negative_control_requires_the_violation_to_happen(self):
        names = failed(FakeRun(True), "unsafe")
        self.assertIn("replacement-was-told-of-the-dead-generations-completion", names)
        self.assertIn("interrupt-arrived-after-the-replacement-was-admitted", names)
        self.assertIn("delivery-crossed-generations", names)

    def test_only_device_writes_to_the_interrupt_range_are_counted(self):
        device = ("memory_region_ops_write cpu -1 mr 0x5 addr 0xfee00000 value 0x4f size 4 "
                  "name 'vtd-ir'")
        self.assertEqual(MSI_WRITE.match(device).group(1), "4f")
        self.assertIsNone(MSI_WRITE.match(device.replace("cpu -1", "cpu 0")))
        self.assertIsNone(MSI_WRITE.match(device.replace("'vtd-ir'", "'serial'")))

    def test_both_policies_run_the_same_plan(self):
        entries = qnx_irq.catalogue()
        self.assertEqual({e["policy"] for e in entries}, {"firewall", "unsafe"})
        self.assertEqual(len({(e["plan"], e["cycles"], e["seed"], e["kind"]) for e in entries}), 1)


if __name__ == "__main__":
    unittest.main()
