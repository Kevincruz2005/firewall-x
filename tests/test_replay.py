"""docs/replay.html must be exactly what the published archives produce.

Unpacks only the scenarios the page shows, so it runs in a second or two.
"""

import tarfile
import tempfile
import unittest
from pathlib import Path

from dashboard import replay
from proof import qnx_nic_oracle as nic_oracle

ROOT = Path(__file__).resolve().parent.parent


def extract(run, scenarios, into):
    wanted = tuple(f"{run}/{name}/" for name in scenarios)
    with tarfile.open(ROOT / "evidence" / "native" / f"{run}.tar.xz") as archive:
        members = [member for member in archive.getmembers()
                   if member.name == f"{run}/matrix.json" or member.name.startswith(wanted)]
        # The members are already limited to known paths; the filter is extra where available.
        options = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
        archive.extractall(into, members=members, **options)
    return Path(into) / run


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.run_root = extract(replay.RUN, [s for s, *_ in replay.CRASH + replay.SILENT],
                               cls.directory.name)
        cls.nic_root = extract(replay.NIC_RUN, [s for s, *_ in replay.NIC], cls.directory.name)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def column(self, spec, nic=False):
        if nic:
            return replay.Column(self.nic_root, *spec, source=nic_oracle.E1000_SOURCE_ID)
        return replay.Column(self.run_root, *spec)

    def test_committed_page_matches_archives(self):
        self.assertEqual(replay.render(self.run_root, self.nic_root), replay.OUTPUT.read_text())

    def test_unsafe_run_has_no_refused_transfer(self):
        self.assertIsNone(self.column(replay.CRASH[0]).late_transfer(False))

    def test_baseline_c_refuses_the_transfer_without_probes(self):
        late = self.column(replay.CRASH[1]).late_transfer(False)
        self.assertEqual(late["bytes"], 64)
        self.assertIsNone(late["probe_lines"])

    def test_firewall_run_refuses_one_transfer_then_three_reads(self):
        late = self.column(replay.CRASH[2]).late_transfer(True)
        self.assertEqual(late["bytes"], 64)
        self.assertEqual(late["probe_lines"][1] - late["probe_lines"][0], 2)

    def test_reused_buffer_outcomes(self):
        outcomes = {}
        for spec in replay.CRASH:
            _, cells = self.column(spec).buffers("verify-g2", replay.edu_stale("verify-g2"))
            outcomes[spec[0]] = bool(cells[2]["flag"])
        self.assertEqual(outcomes, {"a-unsafe-outstanding": True, "c-dynamic-outstanding": False,
                                    "crash-outstanding": False})

    def test_silent_failure_baseline_hands_out_reachable_buffers(self):
        _, cells = self.column(replay.SILENT[0]).buffers("admitted-g2", replay.never)
        self.assertEqual([cell["access"] for cell in cells], ["rw", "rw", "rw"])

    def test_silent_failure_firewall_holds_with_bus_mastering_off(self):
        held, _ = self.column(replay.SILENT[1]).buffers("held", replay.never)
        self.assertFalse(held["pci"]["bus_master"])

    def test_network_card_outcomes(self):
        outcomes = {}
        for spec in replay.NIC:
            column = self.column(spec, nic=True)
            marked = column.record("marked-g2")["data"][2]
            verify = column.record("verify-g2")["data"][2]
            outcomes[spec[0]] = (verify != marked, replay.numbers(verify))
        self.assertTrue(outcomes["nic-a-unsafe-posted"][0])
        self.assertEqual(len(outcomes["nic-a-unsafe-posted"][1]), 1)
        self.assertEqual(outcomes["nic-crash-posted"], (False, []))

    def test_no_local_paths_in_page(self):
        page = replay.OUTPUT.read_text()
        for fragment in ("/home/", "/tmp/", "file://"):
            self.assertNotIn(fragment, page)


if __name__ == "__main__":
    unittest.main()
