"""Handoff certificates: derived from evidence, chained, and tamper-evident.

Synthetic fixtures only. They exercise the certificate code, never QNX.
"""

import copy
import tempfile
import unittest
from pathlib import Path

from proof import handoff_certificate as certificate
from tests.test_qnx_matrix_oracle import Fixture


def prepared(fixture):
    fixture.lines.insert(-4, "FW restarting retired=1 generation=2")
    fixture.lines.insert(-4, "FW exit generation=1 pid=7 kind=unexpected signal=9 notice=pulse")
    fixture.lines.insert(-4, "FW held generation=1 token=1 submitted=1 completed=0")
    return fixture


def issued(fixture, scenario="fixture"):
    prepared(fixture)
    with tempfile.TemporaryDirectory() as directory:
        fixture.write(Path(directory))
        return certificate.issue(directory, scenario)


class Issue(unittest.TestCase):
    def test_one_certificate_per_retired_generation_in_order(self):
        found = issued(Fixture())
        self.assertEqual([1, 2], [item["retired_generation"] for item in found])
        self.assertEqual(2, found[0]["successor_generation"])
        self.assertIsNone(found[1]["successor_generation"])
        self.assertEqual({"pid": 7, "kind": "unexpected", "signal": 9, "crash_point": "outstanding"},
                         found[0]["death"])

    def test_chain_starts_at_the_scenario_and_links_forward(self):
        first, second = issued(Fixture())
        self.assertEqual(certificate.genesis("fixture"), first["previous"])
        self.assertEqual(first["hash"], second["previous"])
        self.assertEqual([], certificate.check_chain([first, second], "fixture"))

    def test_page_hashes_bind_the_recorded_snapshots(self):
        first = issued(Fixture())[0]
        digest = first["observed"]["successor_verify"]["page_sha256"]
        self.assertEqual(5, len(digest))
        self.assertTrue(all(len(item) == 64 for item in digest))

    def test_corrupted_successor_buffer_is_stated(self):
        fixture = Fixture()
        fixture.corrupt_reused_buffer()
        first = issued(fixture)[0]
        self.assertEqual([2], first["observed"]["corrupted_pages"])
        self.assertIn("successor-buffer-corrupted", first["unmet"])
        self.assertEqual("criteria-unmet", first["outcome"])

    def test_pool_reachable_before_grant_is_stated(self):
        fixture = Fixture()
        fixture.access["admitted-g2"][1] = "rw"
        self.assertIn("pool-reachable-before-grant", issued(fixture)[0]["unmet"])

    def test_different_evidence_gives_different_hashes(self):
        clean = issued(Fixture())
        other = Fixture()
        other.corrupt_reused_buffer()
        self.assertNotEqual(clean[0]["hash"], issued(other)[0]["hash"])


class Tamper(unittest.TestCase):
    def setUp(self):
        self.chain = issued(Fixture())

    def test_edited_content_breaks_its_hash(self):
        edited = copy.deepcopy(self.chain)
        edited[0]["outcome"] = "all-criteria-met"
        edited[0]["unmet"] = ["x"]
        self.assertTrue(certificate.check_chain(edited, "fixture"))

    def test_removed_recovery_breaks_the_chain(self):
        self.assertTrue(certificate.check_chain(self.chain[1:], "fixture"))

    def test_reordered_recoveries_break_the_chain(self):
        self.assertTrue(certificate.check_chain(self.chain[::-1], "fixture"))

    def test_chain_cannot_be_moved_to_another_scenario(self):
        self.assertTrue(certificate.check_chain(self.chain, "other"))

    def test_recomputation_rejects_certificates_for_edited_evidence(self):
        fixture = prepared(Fixture())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture.write(root)
            stored = certificate.issue(root, "fixture")
            self.assertEqual([], certificate.recompute(root, "fixture", stored))
            (root / "pages" / "4-0.bin").write_bytes(b"\x01" * 4096)
            self.assertTrue(certificate.recompute(root, "fixture", stored))


if __name__ == "__main__":
    unittest.main()
