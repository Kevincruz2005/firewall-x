"""The matrix judge must accept a proper breaker run and reject each way it can go wrong.

Synthetic fixtures. They exercise the judge only and are never evidence about QNX.
"""

import tempfile
import unittest
from pathlib import Path

from proof import qnx_matrix, qnx_matrix_oracle as oracle
from tests.test_qnx_matrix_oracle import BASE, CLOSED, OWNED, Fixture

LIMIT, BASE_MS, CAP_MS = 2, 400, 1600


class Breaker(Fixture):
    """Two generations that die before submitting, then restart-limit."""

    def __init__(self):
        super().__init__()
        self.pages["dying-g2"] = list(self.pages["done-g2"])
        self.access["dying-g2"], self.engine["dying-g2"] = list(OWNED), False
        self.pages["held"] = list(self.pages["dying-g2"])
        self.access["held"], self.engine["held"] = list(CLOSED), False
        self.engine["dying-g1"] = False
        self.timeline = [(10.0, "FW restart_delay generation=1 failures=1 delay_ms=400"),
                         (10.5, "FW spawn generation=2 pid=2")]
        self.lines = [
            f"FW pool devfn=0x08 bar=0xfea00000 base={BASE:#x} pages=3",
            "FW attestation unmapped_read=refused unmapped_write=refused",
            "FW spawn generation=1 pid=1",
            "FW_DRV dying generation=1 point=before-submit",
            "FW retirement generation=1 policy=firewall outstanding=0 held=3 revoked=3 probes_refused=3 reason=none",
            "FW restart_delay generation=1 failures=1 delay_ms=400",
            "FW restarting retired=1 generation=2",
            "FW attestation unmapped_read=refused unmapped_write=refused",
            "FW spawn generation=2 pid=2",
            "FW_DRV dying generation=2 point=before-submit",
            "FW retirement generation=2 policy=firewall outstanding=0 held=3 revoked=3 probes_refused=3 reason=none",
            "FW restart_denied generation=2 failures=2 limit=2",
            "FW failed_safe generation=2 held=3 reason=restart-limit",
            "FW_TEST hold_announced=0", "FW_TEST hold_alive=0", "FW_TEST outsider_exit=0",
            "FW contained bus_master=off",
        ]

    def write(self, root):
        super().write(root)
        (root / "timeline.log").write_text("".join(f"{t:9.3f} {text}\n" for t, text in self.timeline))


class BreakerOracleTest(unittest.TestCase):
    def judge(self, fixture):
        definition = qnx_matrix.scenario("breaker", [], "circuit-open", "before-submit", 10,
                                         kind="hold", reason="restart-limit",
                                         restart={"limit": LIMIT, "base_ms": BASE_MS, "cap_ms": CAP_MS})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture.write(root)
            return oracle.judge(definition, root)

    def failed(self, verdict):
        return {check["name"] for check in verdict["checks"] if not check["passed"]}

    def test_proper_breaker_run_passes(self):
        verdict = self.judge(Breaker())
        self.assertTrue(verdict["passed"], self.failed(verdict))
        self.assertEqual([400], verdict["measurements"]["delays_ms"])

    def test_a_replacement_after_the_breaker_opened_fails(self):
        fixture = Breaker()
        fixture.lines.append("FW spawn generation=3 pid=3")
        self.assertIn("exactly-the-limit-of-generations-ran", self.failed(self.judge(fixture)))

    def test_missing_backoff_fails(self):
        fixture = Breaker()
        fixture.lines.remove("FW restart_delay generation=1 failures=1 delay_ms=400")
        self.assertIn("restarts-were-paced-by-doubling-backoff", self.failed(self.judge(fixture)))

    def test_a_delay_that_the_host_did_not_see_fails(self):
        fixture = Breaker()
        fixture.timeline[1] = (10.05, "FW spawn generation=2 pid=2")
        self.assertIn("delay-before-generation-2-was-observed", self.failed(self.judge(fixture)))

    def test_wrong_hold_reason_fails(self):
        fixture = Breaker()
        fixture.lines = [l.replace("reason=restart-limit", "reason=replacement") for l in fixture.lines]
        self.assertIn("held-in-failed-safe-for-the-limit-reason", self.failed(self.judge(fixture)))

    def test_breaker_that_opens_early_fails(self):
        fixture = Breaker()
        fixture.lines = [l.replace("failures=2 limit=2", "failures=1 limit=2") for l in fixture.lines]
        self.assertIn("breaker-opened-at-the-limit", self.failed(self.judge(fixture)))

    def test_written_retained_buffer_fails(self):
        fixture = Breaker()
        fixture.pages["held"][2] = oracle.page(1, 7)
        self.assertIn("retained-leases-untouched", self.failed(self.judge(fixture)))

    def test_unclean_retirement_fails(self):
        fixture = Breaker()
        fixture.lines = [l.replace("probes_refused=3 reason=none", "probes_refused=2 reason=none", 1)
                         for l in fixture.lines]
        self.assertIn("every-retirement-was-clean", self.failed(self.judge(fixture)))


if __name__ == "__main__":
    unittest.main()
