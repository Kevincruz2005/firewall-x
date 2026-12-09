"""The rollback judge must accept a proper run and reject each way it can go wrong.

Synthetic fixtures. They exercise the judge only and are never evidence about QNX.
"""

import json
import tempfile
import unittest
from pathlib import Path

from proof import qnx_matrix_oracle as base, qnx_rollback, qnx_rollback_oracle as oracle

BASE = 0x0A000000
LIMIT = qnx_rollback.LIMIT["limit"]


class Fixture:
    """A faulty update for generations 1..3, rollback, known-good 4..7."""

    def __init__(self, kind="rollback"):
        self.kind = kind
        self.pages, self.access, self.engine = {}, {}, {}
        self.context = {"present": True, "translation_type": 0}
        self.lines = [f"FW pool devfn=0x08 bar=0xfea00000 base={BASE:#x} pages=3"]
        self.faults = []
        if kind == "rollback":
            faulty, good = [1, 2, 3], [4, 5, 6, 7]
        elif kind == "rollback-hold":
            faulty, good = [1, 2, 3, 4, 5, 6], []
        else:
            faulty, good = [1, 2, 3], []
        for g in faulty + good:
            marked = [base.page(g, slot) for slot in range(3)]
            self.add(f"admitted-g{g}", [base.ZERO_PAGE] * 3, ["-", "-", "-", "r", "-"])
            self.add(f"marked-g{g}", marked)
            self.add(f"verify-g{g}", marked)
            self.lines += ["FW attestation unmapped_read=refused unmapped_write=refused",
                           f"FW spawn generation={g} pid={g}"]
            if g in faulty:
                self.lines += [f"FW_DRV build=update generation={g}",
                               f"FW_DRV dying generation={g} point=outstanding"]
                self.add(f"dying-g{g}", marked, engine=True)
                self.faults.append(BASE + 0x2000)
            else:
                done = [base.page(g, 7), base.page(g, 7), marked[2]]
                self.add(f"done-g{g}", done)
                self.lines.append(f"FW_DRV roundtrip generation={g} matched=1")
            self.lines.append(f"FW retirement generation={g} policy=firewall outstanding="
                              f"{int(g in faulty)} held=3 revoked=3 probes_refused=3 reason=none")
            if g == LIMIT and kind != "update-hold":
                driver = oracle.FALLBACK if kind == "rollback" else oracle.FAULTY
                self.lines += [f"FW restart_denied generation={g} failures=3 limit=3",
                               f"FW rollback generation={g} failures=3 driver={driver}"]
        last = (faulty + good)[-1]
        if kind == "rollback":
            self.lines += [f"FW_DRV final generation={last}", "FW_BACKING released",
                           "FW_TEST supervisor_exit=0", "FW_TEST scenario_end"]
        else:
            self.add("held", self.pages[f"dying-g{last}"][:3], ["rw", "rw", "rw", "r", "-"])
            self.lines += [f"FW restart_denied generation={last} failures=3 limit=3",
                           "FW contained bus_master=off",
                           f"FW failed_safe generation={last} held=3 reason=restart-limit",
                           "FW_TEST hold_announced=0", "FW_TEST hold_alive=0",
                           "FW_TEST outsider_exit=0", "FW_TEST scenario_end"]

    def add(self, name, pool, access=("rw", "rw", "rw", "r", "-"), engine=False):
        self.pages[name] = list(pool) + [base.ZERO_PAGE, base.CANARY_PAGE]
        self.access[name] = list(access)
        self.engine[name] = engine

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
                            "context": self.context, "engine_running": self.engine[name],
                            "pci": {"bus_master": name != "held"}})
        (root / "checkpoints.jsonl").write_text(
            "".join(json.dumps(record) + "\n" for record in records))
        (root / "serial-text.log").write_text("\n".join(self.lines) + "\n")
        (root / "vtd.log").write_text("".join(
            f"vtd_dmar_fault sid 0x8 fault 5 addr {address:#x} write 1\n"
            for address in self.faults))


class RollbackOracleTest(unittest.TestCase):
    def judge(self, fixture):
        entry = next(e for e in qnx_rollback.catalogue() if e["kind"] == fixture.kind)
        with tempfile.TemporaryDirectory() as directory:
            fixture.write(Path(directory))
            return oracle.judge(entry, directory)

    def failed(self, verdict):
        return {check["name"] for check in verdict["checks"] if not check["passed"]}

    def test_each_scenario_passes_when_correct(self):
        for kind in ("rollback", "rollback-hold", "update-hold"):
            with self.subTest(kind=kind):
                verdict = self.judge(Fixture(kind))
                self.assertTrue(verdict["passed"], self.failed(verdict))

    def test_stale_write_into_the_known_good_generation_fails(self):
        fixture = Fixture()
        fixture.pages["verify-g4"][base.VICTIM] = base.page(3, 7)
        self.assertIn("reused-pages-intact-in-every-generation", self.failed(self.judge(fixture)))

    def test_in_flight_write_not_refused_by_the_iommu_fails(self):
        fixture = Fixture()
        fixture.faults.pop()
        self.assertIn("emulator-rejected-each-outstanding-write", self.failed(self.judge(fixture)))

    def test_rollback_to_the_wrong_driver_fails(self):
        fixture = Fixture()
        fixture.lines = [line.replace(f"driver={oracle.FALLBACK}", f"driver={oracle.FAULTY}")
                         for line in fixture.lines]
        self.assertIn("rolled-back-once-to-the-known-good-driver",
                      self.failed(self.judge(fixture)))

    def test_faulty_build_after_rollback_fails(self):
        fixture = Fixture()
        fixture.lines.append("FW_DRV build=update generation=5")
        self.assertIn("faulty-build-ran-exactly-the-expected-generations",
                      self.failed(self.judge(fixture)))

    def test_skipped_probe_fails(self):
        fixture = Fixture()
        fixture.lines = [line.replace("generation=2 policy=firewall outstanding=1 held=3 "
                                      "revoked=3 probes_refused=3",
                                      "generation=2 policy=firewall outstanding=1 held=3 "
                                      "revoked=3 probes_refused=0") for line in fixture.lines]
        self.assertIn("every-retirement-revoked-and-probed", self.failed(self.judge(fixture)))

    def test_engine_idle_at_a_faulty_death_fails(self):
        fixture = Fixture()
        fixture.engine["dying-g2"] = False
        self.assertIn("engine-running-at-every-faulty-death", self.failed(self.judge(fixture)))

    def test_rollback_without_a_configured_fallback_fails(self):
        fixture = Fixture("update-hold")
        fixture.lines.insert(5, f"FW rollback generation=3 failures=3 driver={oracle.FAULTY}")
        self.assertIn("rollback-as-configured", self.failed(self.judge(fixture)))

    def test_second_rollback_fails(self):
        fixture = Fixture("rollback-hold")
        fixture.lines.insert(-6, f"FW rollback generation=6 failures=3 driver={oracle.FAULTY}")
        self.assertIn("rollback-as-configured", self.failed(self.judge(fixture)))

    def test_hold_that_lost_a_retained_lease_fails(self):
        fixture = Fixture("update-hold")
        fixture.pages["held"][base.TX] = base.ZERO_PAGE
        self.assertIn("retained-leases-untouched", self.failed(self.judge(fixture)))


if __name__ == "__main__":
    unittest.main()
