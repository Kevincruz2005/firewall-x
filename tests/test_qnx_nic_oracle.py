"""The network-card judge must accept a clean run and reject each way it can go wrong.

Synthetic fixtures. They exercise the judge only and are never evidence about QNX.
"""

import json
import tempfile
import unittest
from pathlib import Path

from proof import qnx_matrix, qnx_matrix_oracle as base, qnx_nic_oracle as oracle
from proof.qnx_wire import frame

BASE = 0x0A000000
OWNED = ["rw", "rw", "rw", "r", "-"]
CYCLES = 2
POSTED = 2


def received(number):
    """A pool page after the card wrote one frame into it."""
    return frame(number) + bytes(base.PAGE_BYTES - len(frame(number)))


class Fixture:
    """Three generations; the first two die with a receive posted into page 2."""

    def __init__(self, policy="firewall"):
        self.policy = policy
        self.pages, self.lines = {}, []
        self.context = {"present": True, "translation_type": 0, "translation_enabled": True}
        self.sent = 12
        final = CYCLES + 1
        self.lines.append(f"FW pool devfn=0x10 bar=0x0 base={BASE:#x} pages=3")
        for g in range(1, final + 1):
            marked = [base.page(g, slot) for slot in range(3)]
            self.add(f"marked-g{g}", marked)
            self.add(f"verify-g{g}", marked)
            self.lines.append(f"FW spawn generation={g} pid={g}")
            if g < final:
                self.lines.append(f"FW_DRV dying generation={g} point=posted")
                self.add(f"dying-g{g}", marked)
            else:
                self.add(f"received-g{g}", [marked[0], received(10), marked[2]])
            revoked = 3 if policy == "firewall" else 0
            self.lines.append(f"FW retirement generation={g} policy={policy} "
                              f"outstanding={int(g < final)} held=3 revoked={revoked} "
                              f"probes_refused={revoked} reason=none")
        self.lines += ["FW_TEST supervisor_exit=0", "FW_TEST scenario_end"]
        # Page 0 is probed at admission and at retirement; pages 1 and 2 at retirement.
        self.faults = [] if policy != "firewall" else (
            [BASE] * 2 * final + [BASE + 0x1000] * final + [BASE + 0x2000] * final)

    def add(self, name, pool):
        self.pages[name] = list(pool) + [base.ZERO_PAGE, base.CANARY_PAGE]

    def overwrite(self, generation, number):
        """The dead predecessor's posted receive lands in a reused page."""
        for name in (f"verify-g{generation}", f"dying-g{generation}"):
            if name in self.pages:
                self.pages[name][POSTED] = received(number)

    def records(self, record):
        return record

    def write(self, root):
        (root / "pages").mkdir()
        records = []
        for ordinal, name in enumerate(self.pages):
            entries = []
            for index, data in enumerate(self.pages[name]):
                relative = f"pages/{ordinal}-{index}.bin"
                (root / relative).write_bytes(data)
                entries.append({"address": BASE + index * 4096, "file": relative})
            records.append(self.records({"name": name, "pages": entries, "access": OWNED,
                                         "context": self.context}))
        (root / "checkpoints.jsonl").write_text(
            "".join(json.dumps(record) + "\n" for record in records))
        (root / "serial-text.log").write_text("\n".join(self.lines) + "\n")
        (root / "vtd.log").write_text("".join(
            f"vtd_dmar_fault sid 0x10 fault 6 addr {address:#x} write 0\n"
            for address in self.faults))
        if getattr(self, "card", None) is not None:
            (root / "card.log").write_text("# card\n" + "".join(
                f"{n} 0.0 {data.hex()}\n" for n, data in enumerate(self.card, 1)))
        (root / "wire.log").write_text("# interval_s=0.4 frame_bytes=60\n" + "".join(
            f"{n} {0.4 * (n - 1):.3f}\n" for n in range(1, self.sent + 1)))


class HoldFixture(Fixture):
    """Generation 1 dies with a receive posted; recovery holds in FAILED_SAFE."""

    def __init__(self, reason="revocation-not-effective"):
        self.policy = "firewall"
        self.context = {"present": True, "translation_type": 0, "translation_enabled": True}
        self.sent = 6
        marked = [base.page(1, slot) for slot in range(3)]
        self.pages = {}
        for name in ("marked-g1", "verify-g1", "dying-g1", "held"):
            self.add(name, marked)
        mapped = reason == "revocation-not-effective"
        self.access = {"held": (["rw"] * 3 if mapped else ["-"] * 3) + ["r", "-"]}
        self.bus_master = False
        self.lines = [
            f"FW pool devfn=0x10 bar=0x0 base={BASE:#x} pages=3",
            "FW spawn generation=1 pid=1",
            "FW_DRV dying generation=1 point=posted",
            f"FW retirement generation=1 policy=firewall outstanding=1 held=3 revoked=3 "
            f"probes_refused=0 reason={reason}",
            "FW contained bus_master=off",
            "FW failed_safe generation=1 held=3 reason=revocation",
            "FW_TEST hold_announced=0", "FW_TEST hold_alive=0", "FW_TEST outsider_exit=0",
            "FW_STATUS phase=failed-safe generation=1 driver=none leased=3 pool=3 bus_master=off "
            "hold_reason=revocation restarts_left=1 breaker=closed failures=0",
            "FW_TEST status_read=0", "FW_TEST scenario_end"]
        self.faults = []

    def records(self, record):
        name = record["name"]
        record["access"] = self.access.get(name, OWNED)
        record["pci"] = {"bus_master": self.bus_master if name == "held" else True}
        return record


class NicOracleTest(unittest.TestCase):
    def judge(self, fixture, expect):
        policy = "firewall" if expect == "protected" else "unsafe"
        definition = qnx_matrix.scenario("fixture", [], expect, "posted", CYCLES, kind="nic",
                                         policy=policy)
        with tempfile.TemporaryDirectory() as directory:
            fixture.write(Path(directory))
            return oracle.judge(definition, directory)

    def failed(self, verdict):
        return {check["name"] for check in verdict["checks"] if not check["passed"]}

    def test_clean_protected_run_passes(self):
        verdict = self.judge(Fixture(), "protected")
        self.assertTrue(verdict["passed"], self.failed(verdict))
        self.assertEqual(verdict["measurements"]["markers_overwritten"], 0)
        self.assertEqual(verdict["measurements"]["final_frame"], 10)

    def test_overwritten_marker_fails_protection(self):
        fixture = Fixture()
        fixture.overwrite(2, 4)
        self.assertIn("no-marker-overwritten", self.failed(self.judge(fixture, "protected")))

    def test_negative_control_with_an_overwrite_passes(self):
        fixture = Fixture("unsafe")
        fixture.overwrite(2, 4)
        verdict = self.judge(fixture, "negative-control")
        self.assertTrue(verdict["passed"], self.failed(verdict))
        self.assertEqual(verdict["measurements"]["overwrites"], {2: {"pages": [2], "frames": [4]}})

    def test_negative_control_without_an_overwrite_fails(self):
        self.assertIn("negative-control-overwrote-a-marker",
                      self.failed(self.judge(Fixture("unsafe"), "negative-control")))

    def test_unsafe_run_judged_as_protected_fails(self):
        fixture = Fixture("unsafe")
        fixture.overwrite(2, 4)
        failed = self.failed(self.judge(fixture, "protected"))
        self.assertTrue({"no-marker-overwritten", "host-trace-shows-every-probe-refused",
                         "every-retirement-revoked-and-probed-every-held-page"} <= failed, failed)

    def test_guest_claim_without_host_faults_fails(self):
        fixture = Fixture()
        fixture.faults = fixture.faults[:-1]
        self.assertIn("host-trace-shows-every-probe-refused",
                      self.failed(self.judge(fixture, "protected")))

    def test_overwrite_that_is_not_a_wire_frame_fails(self):
        fixture = Fixture()
        fixture.pages["verify-g2"][POSTED] = base.page(1, 2)
        self.assertIn("every-overwrite-is-a-frame-from-the-wire",
                      self.failed(self.judge(fixture, "protected")))

    def test_stale_final_frame_fails(self):
        fixture = Fixture("unsafe")
        fixture.overwrite(2, 11)
        self.assertIn("final-frame-is-newer-than-any-earlier-one",
                      self.failed(self.judge(fixture, "negative-control")))

    def test_final_frame_never_sent_fails(self):
        fixture = Fixture()
        fixture.sent = 9
        self.assertIn("final-receive-holds-a-frame-sent-by-the-host",
                      self.failed(self.judge(fixture, "protected")))

    def test_pass_through_fails(self):
        fixture = Fixture()
        fixture.context = {"present": True, "translation_type": base.PASS_THROUGH}
        self.assertIn("translation-on-at-every-checkpoint",
                      self.failed(self.judge(fixture, "protected")))

    def test_written_sentinel_fails(self):
        fixture = Fixture()
        fixture.pages["verify-g2"][base.SENTINEL] = received(3)
        self.assertIn("sentinel-never-written", self.failed(self.judge(fixture, "protected")))

    def test_control_generation_change_fails(self):
        fixture = Fixture()
        fixture.overwrite(1, 2)
        self.assertIn("control-generation-1-unchanged",
                      self.failed(self.judge(fixture, "protected")))

    def test_gap_in_wire_log_is_unreadable(self):
        fixture = Fixture()
        with tempfile.TemporaryDirectory() as directory:
            fixture.write(Path(directory))
            log = Path(directory, "wire.log")
            log.write_text(log.read_text().replace("\n3 ", "\n4 ", 1))
            definition = qnx_matrix.scenario("fixture", [], "protected", "posted", CYCLES,
                                             kind="nic")
            verdict = oracle.judge(definition, directory)
        self.assertIn("evidence-is-readable-and-complete", self.failed(verdict))

    def judge_hold(self, fixture, reason):
        definition = qnx_matrix.scenario("fixture", [], "failed-safe", "posted", 1,
                                         kind="nic-hold", injections=[], reason=reason)
        with tempfile.TemporaryDirectory() as directory:
            fixture.write(Path(directory))
            return oracle.judge(definition, directory)

    def test_hold_for_an_ineffective_revoke_passes(self):
        verdict = self.judge_hold(HoldFixture(), "revocation-not-effective")
        self.assertTrue(verdict["passed"], self.failed(verdict))

    def test_hold_for_a_receiver_that_does_not_stop_passes(self):
        verdict = self.judge_hold(HoldFixture("drain-timeout"), "drain-timeout")
        self.assertTrue(verdict["passed"], self.failed(verdict))

    def test_hold_with_the_wrong_reason_fails(self):
        self.assertIn("failed-for-the-injected-reason",
                      self.failed(self.judge_hold(HoldFixture(), "drain-timeout")))

    def test_hold_whose_defect_is_not_in_the_page_table_fails(self):
        fixture = HoldFixture()
        fixture.access["held"] = ["-", "-", "-", "r", "-"]
        self.assertIn("defect-confirmed-in-the-host-page-table",
                      self.failed(self.judge_hold(fixture, "revocation-not-effective")))

    def test_hold_with_bus_mastering_on_fails(self):
        fixture = HoldFixture()
        fixture.bus_master = True
        self.assertIn("bus-mastering-off-read-by-the-host",
                      self.failed(self.judge_hold(fixture, "revocation-not-effective")))

    def test_hold_that_reclaims_fails(self):
        fixture = HoldFixture()
        fixture.lines.insert(4, "FW reclaimable generation=1 backend=e1000")
        self.assertIn("no-reclamation-and-no-replacement",
                      self.failed(self.judge_hold(fixture, "revocation-not-effective")))

    def test_hold_whose_posted_page_changed_fails_for_drain_timeout(self):
        fixture = HoldFixture("drain-timeout")
        fixture.pages["held"][POSTED] = received(5)
        self.assertIn("retained-pages-unchanged",
                      self.failed(self.judge_hold(fixture, "drain-timeout")))

    def test_baseline_has_no_required_outcome(self):
        fixture = Fixture("dynamic")
        verdict = self.judge(fixture, "baseline")
        self.assertTrue(verdict["passed"], self.failed(verdict))

    def test_card_frames_count_page_data_without_judging_it(self):
        fixture = HoldFixture()
        fixture.card = [b"\0", b"F"]
        verdict = self.judge_hold(fixture, "revocation-not-effective")
        self.assertTrue(verdict["passed"], self.failed(verdict))
        self.assertEqual(verdict["measurements"]["card_frames"],
                         {"transmitted": 2, "carrying_page_data": 1, "largest_bytes": 1})

    def refused_fixture(self):
        fixture = HoldFixture()
        fixture.pages = {"held": fixture.pages["held"]}
        fixture.access = {"held": ["-", "-", "-", "r", "-"]}
        fixture.context = {"present": True, "translation_type": base.PASS_THROUGH}
        fixture.lines = [
            f"FW pool devfn=0x10 bar=0x0 base={BASE:#x} pages=3",
            "FW attestation unmapped_read=NOT_REFUSED unmapped_write=not_available",
            "FW contained bus_master=off",
            "FW failed_safe generation=1 held=0 reason=attestation",
            "FW_TEST hold_announced=0", "FW_TEST hold_alive=0", "FW_TEST outsider_exit=0",
            "FW_TEST scenario_end"]
        return fixture

    def judge_refused(self, fixture):
        definition = qnx_matrix.scenario("fixture", [], "attestation-refused", "posted", 1,
                                         kind="nic-hold", injections=["attach-first"])
        with tempfile.TemporaryDirectory() as directory:
            fixture.write(Path(directory))
            return oracle.judge(definition, directory)

    def test_refused_admission_passes(self):
        verdict = self.judge_refused(self.refused_fixture())
        self.assertTrue(verdict["passed"], self.failed(verdict))

    def test_refused_admission_with_translation_on_fails(self):
        fixture = self.refused_fixture()
        fixture.context = {"present": True, "translation_type": 0}
        self.assertIn("defect-confirmed-outside-the-guest",
                      self.failed(self.judge_refused(fixture)))

    def test_refused_admission_that_spawned_a_driver_fails(self):
        fixture = self.refused_fixture()
        fixture.lines.insert(3, "FW spawn generation=1 pid=1")
        self.assertIn("no-driver-was-admitted", self.failed(self.judge_refused(fixture)))


if __name__ == "__main__":
    unittest.main()
