"""docs/replay.html must be exactly what the published archive produces.

Unpacks only the two scenarios the page shows, so it runs in a second or two.
"""

import tarfile
import tempfile
import unittest
from pathlib import Path

from dashboard import replay

ROOT = Path(__file__).resolve().parent.parent
ARCHIVE = ROOT / "evidence" / "native" / f"{replay.RUN}.tar.xz"
WANTED = tuple(f"{replay.RUN}/{name}" for name, *_ in replay.COLUMNS)


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        with tarfile.open(ARCHIVE) as archive:
            members = [member for member in archive.getmembers()
                       if member.name == f"{replay.RUN}/matrix.json"
                       or member.name.startswith(tuple(prefix + "/" for prefix in WANTED))]
            # The members are already limited to known paths; the filter is extra where available.
            options = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
            archive.extractall(cls.directory.name, members=members, **options)
        cls.run_root = Path(cls.directory.name) / replay.RUN

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_committed_page_matches_archive(self):
        self.assertEqual(replay.render(self.run_root), replay.OUTPUT.read_text())

    def test_unsafe_run_has_no_refused_transfer(self):
        column = replay.Column(self.run_root, *replay.COLUMNS[0])
        self.assertIsNone(column.late_transfer())

    def test_firewall_run_refuses_one_transfer_then_three_reads(self):
        column = replay.Column(self.run_root, *replay.COLUMNS[1])
        late = column.late_transfer()
        self.assertEqual(late["bytes"], 64)
        self.assertEqual(late["probe_lines"][1] - late["probe_lines"][0], 2)

    def test_reused_buffer_outcomes(self):
        outcomes = {}
        for spec in replay.COLUMNS:
            _, cells = replay.Column(self.run_root, *spec).buffers("verify-g2")
            outcomes[spec[0]] = cells[2]["stale"]
        self.assertEqual(outcomes, {"a-unsafe-outstanding": True, "crash-outstanding": False})

    def test_no_local_paths_in_page(self):
        page = replay.OUTPUT.read_text()
        for fragment in ("/home/", "/tmp/", "file://"):
            self.assertNotIn(fragment, page)


if __name__ == "__main__":
    unittest.main()
