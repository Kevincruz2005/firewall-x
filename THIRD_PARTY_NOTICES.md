# THIRD_PARTY_NOTICES.md

List every external dependency with version/commit pin and license. Do NOT include or redistribute proprietary QNX SDK files.

| Component | Version / commit | License | Used for |
|---|---|---|---|
| QEMU system emulator | Ubuntu package `1:8.2.2+ds-0ubuntu1.18`, machine `pc-q35-8.2` | GPL-2.0 and component-specific licenses recorded in the local package copyright file | Optional installed host executable for QNX virtual hardware. See the [upstream license](https://github.com/qemu/qemu/blob/v8.2.2/COPYING). |
| QEMU EDU | Model within the QEMU package above | MIT | Optional emulated PCI device. See the [upstream device source and notice](https://github.com/qemu/qemu/blob/v8.2.2/hw/misc/edu.c). |
| Apache NuttX `drivers/pci/pci_qemu_edu.c` | Commit `e51f0d7dddb2e6d5f330a1af7ba71e98395e3914`, SHA-256 `ec65402220ca479c9778c953765d4d666586e8823091b3f70023ba18d87b5c00` | Apache-2.0, with NuttX `NOTICE` | Third-party driver for the AI evaluation, vendored unmodified in [`third_party/nuttx`](third_party/nuttx/README.md). |
| QEMU EDU device documentation and model source | `docs/specs/edu.rst` and `hw/misc/edu.c` at QEMU `v8.2.2` | GPL-2.0-or-later (`edu.rst`), MIT (`edu.c`) | Copied verbatim into [`ai/eval/device`](ai/eval/device/README.md) as the hardware documentation given to predictors. |
| QNX SDP and QNX OS | SDP 8.0.0 (`qnx800` installation), guest `QNX 8.0.0 x86pc`, `qcc` GCC 12.2.0, SMMUMAN core 0.1.0.06031 | Applicable QNX license certificate and terms | Independently licensed native development and guest runtime dependency. Built images, libraries and SDK files are never committed or redistributed. See the [license setup](NEEDS_HUMAN.md). |

The repository contains original FIREWALL X source and local test evidence. QEMU, GCC, GNU Make and Python are installed separately. The host proof code uses the Python standard library and C standard library.
