import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proof import qnx_matrix
from proof.fault_matrix import build_report
from dashboard.report import render_html
from test_qnx_matrix_oracle import Fixture

ROOT = Path(__file__).resolve().parents[1]


class FaultMatrixTests(unittest.TestCase):
    def test_inventory_matches_spec_and_baselines_remain_pending(self):
        spec = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
        table = spec.split("## 7. Mandatory fault matrix", 1)[1].split("## 8.", 1)[0]
        expected = [
            [cell.strip() for cell in line.strip("|").split("|")]
            for line in table.splitlines()
            if line.startswith("|")
        ][2:]
        report = build_report()
        scenarios = report["scenarios"]
        self.assertEqual(len(scenarios), 19)
        self.assertEqual([[row["scenario"], row["required_outcome"]] for row in scenarios], expected)
        self.assertTrue(all(row["host"] is None for row in scenarios))
        self.assertEqual(
            [(row["id"], row["availability"]) for row in report["baselines"]],
            [("a", "pending"), ("b", "pending"), ("c", "pending")],
        )

    def test_host_counts_and_release_gate_remain_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host_path = root / "host.json"
            host_path.write_text(json.dumps({
                "schema_version": 1, "label": "[HOST-SIM]", "seed": 123, "trials": 1200,
                "scenarios": [{"id": "crash-outstanding", "passed": 1199, "failed": 1}],
            }), encoding="utf-8")
            output_dir = root / "report"
            command = [
                sys.executable, "-m", "proof.fault_matrix",
                "--host-evidence", str(host_path), "--output-dir", str(output_dir),
            ]
            subprocess.run(command, check=True, capture_output=True, cwd=ROOT)
            gate = subprocess.run([*command, "--require-native"], capture_output=True, cwd=ROOT)
            self.assertEqual(gate.returncode, 1)
            report = json.loads((output_dir / "fault_matrix.json").read_text(encoding="utf-8"))
            self.assertEqual(report["release_status"], "blocked")
            self.assertEqual(report["host_suite"]["trials"], 1200)
            self.assertTrue(all(row["native_status"] == "unresolved" for row in report["scenarios"]))
            html = (output_dir / "fault_matrix.html").read_text(encoding="utf-8")
            self.assertIn("Release blocked.", html)
            self.assertIn("1,200 host trials at seed 123. 1 failure.", html)
            self.assertIn("1199 passed, 1 failed", html)
            self.assertEqual(html.count("[UNSUPPORTED]"), 19)
            with (output_dir / "fault_matrix.csv").open(newline="", encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(len(rows), 22)
            crash = next(row for row in rows if row["id"] == "crash-outstanding")
            self.assertEqual(
                (crash["native_status"], crash["host_label"], crash["host_passed"], crash["host_failed"]),
                ("unresolved", "[HOST-SIM]", "1199", "1"),
            )

    def test_rejects_untrusted_host_evidence(self):
        valid = {"id": "crash-outstanding", "passed": 1, "failed": 0}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "host.json"
            for label, rows in [
                ("[NATIVE-HW-EMULATED]", [valid]),
                ("[HOST-SIM]", [valid, valid]),
                ("[HOST-SIM]", [{**valid, "id": "unauthorized-dma"}]),
                ("[HOST-SIM]", [{**valid, "passed": True}]),
                ("[HOST-SIM]", [{**valid, "passed": 3}]),
                ("[HOST-SIM]", []),
            ]:
                with self.subTest(label=label, rows=rows):
                    path.write_text(json.dumps({
                        "schema_version": 1, "label": label, "seed": 1, "trials": 1,
                        "scenarios": rows,
                    }), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        build_report(path)

    def test_native_rows_are_rejudged_from_raw_evidence(self):
        """Synthetic evidence: exercises the report path only."""
        entry = qnx_matrix.scenario("crash-outstanding", ["crash-outstanding"], "protected",
                                    "outstanding", 1)
        fixture = Fixture()
        fixture.corrupt_reused_buffer()
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(qnx_matrix, "catalogue", return_value=[entry]):
            run = Path(directory)
            (run / "environment.json").write_text(json.dumps(
                {"profile": "quick", "accel": "kvm", "qemu": "synthetic", "commit": "0" * 40,
                 "modified_tracked_files": 0}))
            scenario = run / "crash-outstanding"
            scenario.mkdir()
            fixture.write(scenario)
            (scenario / "scenario.json").write_text(json.dumps(entry))
            (scenario / "verdict.json").write_text(json.dumps({"passed": True}))
            report = build_report(native_run=run)
            rows = {row["id"]: row for row in report["scenarios"]}
            self.assertEqual("failed", rows["crash-outstanding"]["native_status"])
            self.assertEqual("not-run", rows["normal-dma"]["native_status"])
            self.assertFalse(report["native_passed"])
            html = render_html(report)
            self.assertIn("Release blocked.", html)
            self.assertIn('class="bad"', html)
            (scenario / "scenario.json").write_text(json.dumps(dict(entry, expect="baseline")))
            with self.assertRaisesRegex(ValueError, "does not match the catalogue"):
                build_report(native_run=run)

    def test_rejects_a_self_reported_deployment_verdict(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "verdict.json"
            path.write_text(json.dumps({
                "passed": True,
                "transport": "resource-manager",
                "hardware_dma_enforcement": "unavailable",
                "verified_cases": ["hardware", "replacement", "revocation"],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing QNX 8.0 guest identity"):
                build_report(qnx_revocation_log=path)
