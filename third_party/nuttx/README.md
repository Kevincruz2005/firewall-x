# Apache NuttX QEMU EDU driver (vendored, unmodified)

`drivers/pci/pci_qemu_edu.c` is copied byte for byte from Apache NuttX at commit `e51f0d7dddb2e6d5f330a1af7ba71e98395e3914` (2026-11-12), SHA-256 `ec65402220ca479c9778c953765d4d666586e8823091b3f70023ba18d87b5c00`. It is licensed under the Apache License 2.0 (`LICENSE`, the Apache-2.0 text from the head of NuttX's `LICENSE` file at that commit); `NOTICE` is NuttX's notice file at that commit.

FIREWALL X uses it as the third-party driver for its AI evaluation. It is never edited here. [`patches/0001-wait-for-dma-completion.patch`](patches/0001-wait-for-dma-completion.patch) is FIREWALL X's fix for its early buffer release; `ai/fix_check.py` applies it to a copy under `build/`, and the patched copy carries a notice that it was modified (Apache-2.0 section 4(b)). Mutants are generated into `build/` and the QNX adaptation lives in [`ai/nuttx`](../../ai/nuttx), which supplies the NuttX kernel interfaces the driver calls.

Source: <https://github.com/apache/nuttx/blob/e51f0d7dddb2e6d5f330a1af7ba71e98395e3914/drivers/pci/pci_qemu_edu.c>
