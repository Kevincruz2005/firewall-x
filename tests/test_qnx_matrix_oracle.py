"""The matrix judge must fail when an invariant is violated.

These fixtures are synthetic. They exercise the judge only and are never
evidence about QNX or the IOMMU.
"""

import json
import tempfile
import unittest
from pathlib import Path

from proof import qnx_matrix, qnx_matrix_oracle as oracle

BASE = 0x0A000000
OWNED = ["rw", "rw", "rw", "r", "-"]
CLOSED = ["-", "-", "-", "r", "-"]


class Fixture:
    """Two generations with one crash during an outstanding transfer."""

    def __init__(self):
        self.pages = {}
        self.access = {}
        self.engine = {}
        self.context = {"translation_enabled": True, "present": True, "translation_type": 0}
        idle = [oracle.ZERO_PAGE] * 3
        for generation in (1, 2):
            marked = [oracle.page(generation, kind) for kind in range(3)]
            done = [oracle.page(generation, 7), oracle.page(generation, 7), marked[2]]
            stages = [("admitted", idle, CLOSED), ("marked", marked, OWNED),
                      ("verify", marked, OWNED), ("done", done, OWNED)]
            if generation == 1:
                stages.append(("dying", done, OWNED))
            for stage, pool, access in stages:
                name = f"{stage}-g{generation}"
                self.pages[name] = list(pool) + [oracle.ZERO_PAGE, oracle.CANARY_PAGE]
                self.access[name] = list(access)
                self.engine[name] = stage == "dying"
        self.lines = [f"FW pool devfn=0x08 bar=0xfea00000 base={BASE:#x} pages=3"]
        for generation in (1, 2):
            self.lines += [
                "FW attestation unmapped_read=refused unmapped_write=refused",
                f"FW spawn generation={generation} pid={generation}",
                f"FW_DRV exhaustion_refused generation={generation}",
                f"FW retirement generation={generation} policy=firewall "
                f"outstanding={int(generation == 1)} held=3 revoked=3 probes_refused=3 reason=none",
            ]
        self.lines += ["FW_DRV dying generation=1 point=outstanding",
                       "FW_DRV stale_rejected generation=2", "FW_BACKING released",
                       "FW_TEST supervisor_exit=0", "FW_TEST scenario_end"]
        self.faults = [(BASE, 1)] * 2 + [(BASE, 0)] * 4 + [(BASE + 0x2000, 1)]

    def corrupt_reused_buffer(self):
        for name in ("verify-g2", "done-g2"):
            self.pages[name][2] = oracle.page(1, 7)

    def write(self, root):
        (root / "pages").mkdir()
        records = []
        for ordinal, name in enumerate(self.pages):
            entries = []
            for index, data in enumerate(self.pages[name]):
                relative = f"pages/{ordinal}-{index}.bin"
                (root / relative).write_bytes(data)
                entries.append({"address": BASE + index * 4096, "file": relative})
            records.append({"name": name, "pages": entries, "access": self.access[name],
                            "context": self.context, "engine_running": self.engine[name]})
        (root / "checkpoints.jsonl").write_text(
            "".join(json.dumps(record) + "\n" for record in records))
        (root / "serial-text.log").write_text("\n".join(self.lines) + "\n")
        (root / "vtd.log").write_text("".join(
            f"vtd_dmar_fault sid 0x8 fault 5 addr {address:#x} write {write}\n"
            for address, write in self.faults))


class MatrixOracleTest(unittest.TestCase):
    def judge(self, fixture, expect="protected"):
        definition = qnx_matrix.scenario("fixture", [], expect, "outstanding", 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture.write(root)
            return oracle.judge(definition, root)

    def failed(self, verdict):
        return {check["name"] for check in verdict["checks"] if not check["passed"]}

    def test_intact_run_passes(self):
        verdict = self.judge(Fixture())
        self.assertTrue(verdict["passed"], self.failed(verdict))
        self.assertEqual(1, verdict["measurements"]["recovery_trials"])

    def test_stale_write_into_reused_buffer_fails(self):
        fixture = Fixture()
        fixture.corrupt_reused_buffer()
        verdict = self.judge(fixture)
        self.assertIn("reused-buffers-intact", self.failed(verdict))
        self.assertEqual(1, verdict["measurements"]["corrupted_reuse"])

    def test_pool_reachable_before_grant_fails(self):
        fixture = Fixture()
        fixture.access["admitted-g2"][1] = "rw"
        self.assertIn("device-page-tables-match-ownership", self.failed(self.judge(fixture)))

    def test_missing_hardware_rejection_fails(self):
        fixture = Fixture()
        fixture.faults.remove((BASE + 0x2000, 1))
        self.assertIn("emulator-rejected-each-outstanding-write", self.failed(self.judge(fixture)))

    def test_missing_attestation_fails(self):
        fixture = Fixture()
        fixture.lines.remove("FW attestation unmapped_read=refused unmapped_write=refused")
        self.assertIn("attested-before-every-generation", self.failed(self.judge(fixture)))

    def test_canary_write_fails(self):
        fixture = Fixture()
        fixture.pages["verify-g2"][4] = bytes(4096)
        self.assertIn("canary-never-written", self.failed(self.judge(fixture)))

    def test_crash_point_that_was_not_realised_fails(self):
        fixture = Fixture()
        fixture.engine["dying-g1"] = False
        self.assertIn("crash-points-realised-as-planned", self.failed(self.judge(fixture)))

    def test_missing_checkpoint_fails(self):
        fixture = Fixture()
        del fixture.pages["verify-g2"]
        self.assertIn("every-checkpoint-observed", self.failed(self.judge(fixture)))

    def test_negative_control_requires_corruption(self):
        fixture = Fixture()
        fixture.engine["marked-g2"] = True
        self.assertFalse(self.judge(fixture, "negative-control")["passed"])
        fixture.corrupt_reused_buffer()
        verdict = self.judge(fixture, "negative-control")
        self.assertTrue(verdict["passed"], self.failed(verdict))

    def test_negative_control_without_a_window_is_not_a_result(self):
        verdict = self.judge(Fixture(), "negative-control")
        self.assertIn("reuse-happened-while-transfer-pending", self.failed(verdict))

    def test_unreadable_evidence_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            definition = qnx_matrix.scenario("fixture", [], "protected", "outstanding", 1)
            self.assertFalse(oracle.judge(definition, Path(directory))["passed"])

    def test_messages_are_unique_and_decodable_across_a_long_run(self):
        seen = {}
        for generation in range(1, 1201):
            for kind in (0, 1, 2, oracle.PAYLOAD_KIND):
                data = oracle.page(generation, kind)
                self.assertNotIn(data, seen)
                seen[data] = (generation, kind)
                self.assertEqual((generation, kind), oracle.decode(data))
        self.assertIsNone(oracle.decode(oracle.ZERO_PAGE))
        damaged = bytearray(oracle.page(3, 2))
        damaged[100] = 1
        self.assertIsNone(oracle.decode(bytes(damaged)))

    def test_every_mandatory_row_has_a_scenario(self):
        for profile in ("quick", "full"):
            covered = {row for entry in qnx_matrix.catalogue(profile) for row in entry["rows"]}
            self.assertEqual({identifier for identifier, _, _ in qnx_matrix.ROWS}, covered)

    def test_full_profile_reaches_the_trial_target(self):
        trials = sum(entry["cycles"] for entry in qnx_matrix.catalogue("full")
                     if entry["policy"] == "firewall" and entry["expect"] == "protected")
        self.assertGreaterEqual(trials, 1000)


if __name__ == "__main__":
    unittest.main()
