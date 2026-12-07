"""The TLA+ model must keep finding what it is meant to find.

Skipped without Java and tla2tools.jar. These runs take a few seconds each.
"""

import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_tla", ROOT / "scripts" / "check-tla.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
JAVA, JAR = check.find_tools()


class Predictions(unittest.TestCase):
    def test_every_policy_and_ablation_has_a_prediction(self):
        policies = {key[0] for key in check.PREDICTIONS}
        self.assertEqual({"firewall", "dynamic", "static", "unsafe"}, policies)
        ablations = {key[2] for key in check.PREDICTIONS if key[2]}
        self.assertEqual({frozenset({"no-drain"}), frozenset({"no-probe"}),
                          frozenset({"no-drain", "no-probe"})}, ablations)

    def test_configuration_names_the_checked_invariant(self):
        text = check.config("unsafe", set(), set(), "Integrity")
        self.assertIn("INVARIANT Integrity", text)
        self.assertIn('Policy = "unsafe"', text)


@unittest.skipUnless(JAVA, "Java and tla2tools.jar are not installed")
class Model(unittest.TestCase):
    def run_one(self, policy, faults, mutations, invariant):
        with tempfile.TemporaryDirectory() as directory:
            return check.run_tlc(JAVA, JAR, Path(directory), policy, faults, mutations, invariant)

    def test_unsafe_reuse_violates_integrity_with_a_trace_that_ends_in_a_stale_landing(self):
        result = self.run_one("unsafe", set(), set(), "Integrity")
        self.assertTrue(result["violated"])
        states = re.findall(r"^State \d+: <(\w+)", result["log"], re.MULTILINE)
        self.assertEqual("Land", states[-1])
        self.assertIn("Restart", states)

    def test_firewall_holds_every_invariant_under_every_fault(self):
        for faults in (set(), {"revoke-ineffective"}, {"passthrough"}, {"drain-timeout"},
                       {"revoke-ineffective", "drain-timeout"}):
            for invariant in check.SAFETY:
                self.assertFalse(self.run_one("firewall", faults, set(), invariant)["violated"],
                                 (faults, invariant))

    def test_removing_both_guards_under_an_ineffective_revoke_is_found(self):
        # Sensitivity: the checker must find a violation once the protections are gone.
        result = self.run_one("firewall", {"revoke-ineffective"}, {"no-drain", "no-probe"}, "Integrity")
        self.assertTrue(result["violated"])

    def test_failed_safe_is_terminal_and_types_hold(self):
        self.assertFalse(self.run_one("firewall", {"drain-timeout"}, set(), "structure")["violated"])


if __name__ == "__main__":
    unittest.main()
