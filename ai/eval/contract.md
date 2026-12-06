# Platform contract for the NuttX EDU driver on QNX

The driver file is compiled unchanged. Its probe function is called once, as root, on QNX 8.0 under QEMU 8.2.2 (`q35`, emulated Intel VT-d IOMMU, one EDU device). The NuttX calls it makes behave as follows.

## Device and bus
- `pci_enable_device` turns memory decoding on; `pci_disable_device` turns it off. Both return 0.
- `pci_set_master` / `pci_clear_master` turn PCI bus mastering on / off. The device can perform DMA only while bus mastering is on.
- `pci_resource_flags(dev, 0)` reports a memory BAR; `pci_map_bar(dev, 0)` returns the device's 1 MiB register window. Other BARs: 0 and NULL.

## Interrupts
- The device's interrupts are delivered as MSI with a single vector, in both halves of the driver. `pci_get_irq` and `pci_alloc_irq(dev, &irq, 1)` (which returns 1) both give that vector; `pci_connect_irq` returns 0 for it; `pci_release_irq` returns 0 and has no other effect. `pci_enable_irq` / `pci_disable_irq` change only the PCI legacy-interrupt disable bit, which does not affect MSI delivery.
- `irq_attach` starts a dedicated thread that calls the handler once per interrupt message, outside interrupt context. While `up_disable_irq` is in effect, a received interrupt waits until `up_enable_irq`. `irq_detach` stops delivery; an interrupt not yet handled is dropped.
- `nxsem_init`, `nxsem_wait`, `nxsem_post` and `nxsem_destroy` are POSIX semaphores; `nxsem_wait` blocks until posted.

## DMA memory
- `kmm_malloc(n)` returns page-aligned memory whose CPU address equals its bus address, filled with `0x5A`, for up to 8,192 bytes (larger requests return NULL). Each allocation gets its own slot surrounded by pages the device cannot reach. While allocated, the slot's pages are mapped read/write for the device in the IOMMU.
- `kmm_free(p)` first records the release, then unmaps the slot from the IOMMU and fills it with `0xF7`. Freeing a pointer that was not returned by `kmm_malloc`, or freeing twice, is recorded and has no other effect.
- The device can reach only currently allocated slots and one read-only page of zeros. The IOMMU refuses any other device access and records it.
- `usleep` sleeps.

## Around the driver
- Before the probe the harness confirms that the IOMMU refuses a device read and a device write of an unmapped page (these two refusals are expected and not counted).
- After the probe returns the harness records whether bus mastering is on and how many buffers remain allocated, reads the device state, waits 300 ms, reads again, then turns bus mastering off and waits for the device to finish.
- A driver that has not returned after 15 s is stopped and counted as not completing.
