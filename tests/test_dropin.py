"""Host-only tests of the drop-in guardian judge."""

import struct
import unittest

from proof import qnx_dropin_oracle as oracle


class DriverBlock(unittest.TestCase):
    def test_matches_the_checksum_the_driver_logs(self):
        # pci_qemu_edu_test_dma logs "Test block checksum 0xb4908b8a" for this data.
        block = oracle.driver_block()
        self.assertEqual(len(block), oracle.BLOCK)
        words = struct.unpack(f"<{oracle.BLOCK // 4}I", block)
        self.assertEqual(sum(words) & 0xFFFFFFFF, 0xB4908B8A)

    def test_is_not_the_marker(self):
        self.assertNotIn(bytes([oracle.MARKER]) * 8, oracle.driver_block())


if __name__ == "__main__":
    unittest.main()
