"""verify-evidence.py must notice edited evidence and edited verdicts.

Synthetic fixtures only. They exercise the verifier, never QNX or the IOMMU.
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("verify_evidence", ROOT / "scripts" / "verify-evidence.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def verdict(passed=True, **changes):
    value = {"passed": passed, "checks": [{"name": "a", "passed": True, "detail": "x"}],
             "measurements": {"recovery_trials": 10}, "trials": [{"generation": 2}]}
    value.update(changes)
    return value


class Manifest(unittest.TestCase):
    def make(self):
        directory = tempfile.TemporaryDirectory()
        run = Path(directory.name)
        (run / "s1").mkdir()
        (run / "s1" / "vtd.log").write_text("trace")
        (run / "s1" / "boot.ifs").write_bytes(b"image")
        (run / "environment.json").write_text("{}")
        self.addCleanup(directory.cleanup)
        return run

    def test_absent_until_written(self):
        run = self.make()
        self.assertEqual(verify.check_manifest(run)[0], "absent")
        verify.write_manifest(run)
        self.assertEqual(verify.check_manifest(run), ("intact", []))

    def test_boot_images_are_not_evidence(self):
        run = self.make()
        self.assertNotIn("s1/boot.ifs", verify.evidence_files(run))

    def test_edit_addition_and_removal_are_reported(self):
        run = self.make()
        verify.write_manifest(run)
        (run / "s1" / "vtd.log").write_text("edited")
        (run / "extra.log").write_text("new")
        (run / "environment.json").unlink()
        state, problems = verify.check_manifest(run)
        self.assertEqual(state, "changed")
        self.assertEqual(problems, ["missing: environment.json", "not in manifest: extra.log",
                                    "changed: s1/vtd.log"])


class Certificates(unittest.TestCase):
    def make(self):
        from tests.test_qnx_matrix_oracle import Fixture
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        run = Path(directory.name)
        (run / "fixture").mkdir()
        Fixture().write(run / "fixture")
        (run / "fixture" / "scenario.json").write_text("{}")
        (run / "broken").mkdir()
        (run / "broken" / "scenario.json").write_text("{}")
        return run

    def test_scenarios_without_usable_evidence_are_recorded_not_skipped_silently(self):
        run = self.make()
        count, skipped = verify.issue_certificates(run)
        self.assertEqual(2, count)
        self.assertEqual(["broken"], list(skipped))

    def test_intact_certificates_match(self):
        run = self.make()
        verify.issue_certificates(run)
        count, problems, skipped = verify.check_certificates(run)
        self.assertEqual((2, []), (count, problems))
        self.assertEqual(["broken"], list(skipped))

    def test_deleting_a_scenarios_chain_is_noticed_without_a_manifest(self):
        run = self.make()
        verify.issue_certificates(run)
        (run / "certificates" / "fixture.jsonl").unlink()
        self.assertTrue(any("no stored chain" in item for item in verify.check_certificates(run)[1]))

    def test_editing_a_stored_certificate_is_noticed_without_a_manifest(self):
        run = self.make()
        verify.issue_certificates(run)
        path = run / "certificates" / "fixture.jsonl"
        path.write_text(path.read_text().replace("integrity-criteria-met", "integrity-criteria-unmet", 1))
        self.assertTrue(verify.check_certificates(run)[1])

    def test_absent_certificate_directory_is_not_a_problem(self):
        self.assertEqual((None, [], {}), verify.check_certificates(self.make()))


class Comparison(unittest.TestCase):
    def test_identical_verdicts_match(self):
        self.assertEqual(verify.compare_verdict(verdict(), verdict()), [])

    def test_flipped_pass_flag(self):
        problems = verify.compare_verdict(verdict(passed=True), verdict(passed=False))
        self.assertTrue(any(item.startswith("passed:") for item in problems))

    def test_a_check_outcome_changed(self):
        fresh = verdict(checks=[{"name": "a", "passed": False, "detail": "y"}])
        self.assertIn("the set of checks and their outcomes differs",
                      verify.compare_verdict(verdict(), fresh))

    def test_changed_measurements_and_trials(self):
        fresh = verdict(measurements={"recovery_trials": 9}, trials=[])
        problems = verify.compare_verdict(verdict(), fresh)
        self.assertIn("measurements differ", problems)
        self.assertIn("per-trial records differ", problems)

    def test_detail_text_alone_is_not_a_difference(self):
        fresh = verdict(checks=[{"name": "a", "passed": True, "detail": "other wording"}])
        self.assertEqual(verify.compare_verdict(verdict(), fresh), [])

    def test_summary_row_status_edit(self):
        row = {"id": "r", "status": "passed", "evidence": ["s1"], "label": "l"}
        fresh = {"rows": [dict(row, status="failed")], "policies": {}, "oracle_sensitivity": []}
        recorded = {"rows": [row], "policies": {}, "oracle_sensitivity": []}
        self.assertEqual(verify.compare_summary(recorded, fresh), ["the nineteen mandatory rows differ"])
        self.assertEqual(verify.compare_summary(recorded, dict(fresh, rows=[row])), [])

    def test_summary_policy_edit(self):
        base = {"rows": [], "oracle_sensitivity": []}
        problems = verify.compare_summary(dict(base, policies={"static": {"corrupted_reuse": 0}}),
                                          dict(base, policies={"static": {"corrupted_reuse": 81}}))
        self.assertEqual(problems, ["per-policy counts differ"])


@unittest.skipUnless((ROOT / "evidence/raw-local/qnx-matrix-full-kvm-5b6b698/environment.json").exists(),
                     "the full native run is kept locally, not in git")
class RealRun(unittest.TestCase):
    def test_recorded_full_run_recomputes_to_the_recorded_result(self):
        result = verify.verify(ROOT / "evidence/raw-local/qnx-matrix-full-kvm-5b6b698")
        self.assertEqual(result["problems"], [])
        self.assertTrue(result["verified"])
        self.assertEqual(len(result["scenarios"]), 37)


if __name__ == "__main__":
    unittest.main()
