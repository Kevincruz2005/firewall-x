"""Host-only tests of the security-policy judge."""

import unittest

from proof import qnx_secpol_oracle as oracle


class ProbeResults(unittest.TestCase):
    def test_reads_allowed_refused_and_did_not_complete(self):
        lines = [
            "FW_PROBE op=map-device-registers result=refused errno=1",
            "FW_TEST probe who=policy-alone op=map-device-registers exit=0",
            "FW_TEST probe who=policy-alone op=pci-config-read exit=139",
            "FW_PROBE op=pci-attach-owner result=allowed pci_err=0",
            "FW_TEST probe who=control op=pci-attach-owner exit=0",
            "FW_PROBE op=pci-attach-owner result=refused pci_err=19",
            "FW_TEST probe who=deployed op=pci-attach-owner exit=0",
        ]
        results = oracle.probe_results(lines)
        self.assertEqual(results["policy-alone"], {
            "map-device-registers": "refused:errno=1",
            "pci-config-read": "did-not-complete:exit=139"})
        self.assertEqual(results["control"], {"pci-attach-owner": "allowed"})
        self.assertEqual(results["deployed"], {"pci-attach-owner": "refused:pci_err=19"})

    def test_a_report_never_carries_over_to_the_next_process(self):
        lines = ["FW_PROBE op=io-privilege result=allowed errno=0",
                 "FW_TEST probe who=control op=io-privilege exit=0",
                 "FW_TEST probe who=deployed op=io-privilege exit=139"]
        results = oracle.probe_results(lines)
        self.assertEqual(results["deployed"]["io-privilege"], "did-not-complete:exit=139")


if __name__ == "__main__":
    unittest.main()
