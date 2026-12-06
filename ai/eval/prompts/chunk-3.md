You are predicting the outcome of experiments that have NOT been run yet. Use no
tools beyond reading this file once; everything you may use is below. Do not
look for, and do not use, any other file, execution result or source.

A third-party driver (Apache NuttX, QEMU EDU device) runs once per experiment
on the platform described in the contract. Each experiment is a pair (item,
scenario). Items are the ORIGINAL driver (if listed) and mutants, each given
as a unified diff against the original. For every item, predict which
scenarios will violate which properties when judged from the device's actual
behaviour (IOMMU records, memory and DMA engine state read from outside the
machine), not from the driver's own messages.

Scenarios:
- normal: no injected fault.
- late-irq: every interrupt reaches the driver's handler 250 ms after it fires.
- spurious-N (N = 1..10): immediately before the driver's N-th call to
  nxsem_wait blocks, the harness writes 0x40000000 to the EDU interrupt raise
  register (offset 0x60). If the driver makes fewer than N such calls, nothing
  is injected.

Properties:
- dma-outside-owned-memory: the IOMMU records a device access to memory the
  driver does not own at that moment (not allocated, or already released),
  apart from the harness's own two pre-probe checks; or such memory changes.
- device-rejected-dma: the device model refuses a DMA request as outside its
  range (QEMU reports a hardware error and the machine stops).
- released-while-busy: a DMA buffer is released while the DMA engine runs.
- did-not-complete: the driver does not return within 15 s, or its process
  fails (for example a memory fault).
- not-quiescent-at-return: when the driver returns, the DMA engine is running,
  bus mastering is on, or a DMA buffer is still allocated.

Answer with ONE JSON object and nothing else:
{"items": [
  {"id": "M001",
   "violations": [{"scenarios": ["normal", "spurious-*"],
                   "properties": ["did-not-complete"],
                   "confidence": 0.8}],
   "hypothesis": "one sentence on what the change does to the DMA lifecycle"}
]}
Rules: include every listed item exactly once. "violations" lists only the
pairs you expect to violate at least one property; any pair you do not list is
predicted clean. "scenarios" may use "*" for all twelve and "spurious-*" for
all ten spurious scenarios. "confidence" is your probability, in [0, 1], that
the listed pairs violate the listed properties. Use several entries when
scenarios differ in properties or confidence. An empty "violations" list means
you expect every scenario to be clean.

Items in this request (54): M109, M110, M111, M112, M113, M114, M115, M116, M117, M118, M119, M120, M121, M122, M123, M124, M125, M126, M127, M128, M129, M130, M131, M132, M133, M134, M135, M136, M137, M138, M139, M140, M141, M142, M143, M144, M145, M146, M147, M148, M149, M150, M151, M152, M153, M154, M155, M156, M157, M158, M159, M160, M161, M162

=== PLATFORM CONTRACT ===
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

=== DEVICE DOCUMENTATION: QEMU v8.2.2 docs/specs/edu.rst ===

EDU device
==========

..
   Copyright (c) 2014-2015 Jiri Slaby

   This document is licensed under the GPLv2 (or later).

This is an educational device for writing (kernel) drivers. Its original
intention was to support the Linux kernel lectures taught at the Masaryk
University. Students are given this virtual device and are expected to write a
driver with I/Os, IRQs, DMAs and such.

The devices behaves very similar to the PCI bridge present in the COMBO6 cards
developed under the Liberouter wings. Both PCI device ID and PCI space is
inherited from that device.

Command line switches
---------------------

``-device edu[,dma_mask=mask]``
    ``dma_mask`` makes the virtual device work with DMA addresses with the given
    mask. For educational purposes, the device supports only 28 bits (256 MiB)
    by default. Students shall set dma_mask for the device in the OS driver
    properly.

PCI specs
---------

PCI ID:
   ``1234:11e8``

PCI Region 0:
   I/O memory, 1 MB in size. Users are supposed to communicate with the card
   through this memory.

MMIO area spec
--------------

Only ``size == 4`` accesses are allowed for addresses ``< 0x80``.
``size == 4`` or ``size == 8`` for the rest.

0x00 (RO) : identification
            Value is in the form ``0xRRrr00edu`` where:
	    - ``RR`` -- major version
	    - ``rr`` -- minor version

0x04 (RW) : card liveness check
	    It is a simple value inversion (``~`` C operator).

0x08 (RW) : factorial computation
	    The stored value is taken and factorial of it is put back here.
	    This happens only after factorial bit in the status register (0x20
	    below) is cleared.

0x20 (RW) : status register
            Bitwise OR of:

            0x01
              computing factorial (RO)
	    0x80
              raise interrupt after finishing factorial computation

0x24 (RO) : interrupt status register
	    It contains values which raised the interrupt (see interrupt raise
	    register below).

0x60 (WO) : interrupt raise register
	    Raise an interrupt. The value will be put to the interrupt status
	    register (using bitwise OR).

0x64 (WO) : interrupt acknowledge register
	    Clear an interrupt. The value will be cleared from the interrupt
	    status register. This needs to be done from the ISR to stop
	    generating interrupts.

0x80 (RW) : DMA source address
	    Where to perform the DMA from.

0x88 (RW) : DMA destination address
	    Where to perform the DMA to.

0x90 (RW) : DMA transfer count
	    The size of the area to perform the DMA on.

0x98 (RW) : DMA command register
            Bitwise OR of:

            0x01
              start transfer
	    0x02
              direction (0: from RAM to EDU, 1: from EDU to RAM)
	    0x04
              raise interrupt 0x100 after finishing the DMA

IRQ controller
--------------

An IRQ is generated when written to the interrupt raise register. The value
appears in interrupt status register when the interrupt is raised and has to
be written to the interrupt acknowledge register to lower it.

The device supports both INTx and MSI interrupt. By default, INTx is
used. Even if the driver disabled INTx and only uses MSI, it still
needs to update the acknowledge register at the end of the IRQ handler
routine.

DMA controller
--------------

One has to specify, source, destination, size, and start the transfer. One
4096 bytes long buffer at offset 0x40000 is available in the EDU device. I.e.
one can perform DMA to/from this space when programmed properly.

Example of transferring a 100 byte block to and from the buffer using a given
PCI address ``addr``:

::

  addr     -> DMA source address
  0x40000  -> DMA destination address
  100      -> DMA transfer count
  1        -> DMA command register
  while (DMA command register & 1)
      ;

::

  0x40000  -> DMA source address
  addr+100 -> DMA destination address
  100      -> DMA transfer count
  3        -> DMA command register
  while (DMA command register & 1)
      ;

=== DEVICE MODEL SOURCE: QEMU v8.2.2 hw/misc/edu.c ===
/*
 * QEMU educational PCI device
 *
 * Copyright (c) 2012-2015 Jiri Slaby
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
 * DEALINGS IN THE SOFTWARE.
 */

#include "qemu/osdep.h"
#include "qemu/units.h"
#include "hw/pci/pci.h"
#include "hw/hw.h"
#include "hw/pci/msi.h"
#include "qemu/timer.h"
#include "qom/object.h"
#include "qemu/main-loop.h" /* iothread mutex */
#include "qemu/module.h"
#include "qapi/visitor.h"

#define TYPE_PCI_EDU_DEVICE "edu"
typedef struct EduState EduState;
DECLARE_INSTANCE_CHECKER(EduState, EDU,
                         TYPE_PCI_EDU_DEVICE)

#define FACT_IRQ        0x00000001
#define DMA_IRQ         0x00000100

#define DMA_START       0x40000
#define DMA_SIZE        4096

struct EduState {
    PCIDevice pdev;
    MemoryRegion mmio;

    QemuThread thread;
    QemuMutex thr_mutex;
    QemuCond thr_cond;
    bool stopping;

    uint32_t addr4;
    uint32_t fact;
#define EDU_STATUS_COMPUTING    0x01
#define EDU_STATUS_IRQFACT      0x80
    uint32_t status;

    uint32_t irq_status;

#define EDU_DMA_RUN             0x1
#define EDU_DMA_DIR(cmd)        (((cmd) & 0x2) >> 1)
# define EDU_DMA_FROM_PCI       0
# define EDU_DMA_TO_PCI         1
#define EDU_DMA_IRQ             0x4
    struct dma_state {
        dma_addr_t src;
        dma_addr_t dst;
        dma_addr_t cnt;
        dma_addr_t cmd;
    } dma;
    QEMUTimer dma_timer;
    char dma_buf[DMA_SIZE];
    uint64_t dma_mask;
};

static bool edu_msi_enabled(EduState *edu)
{
    return msi_enabled(&edu->pdev);
}

static void edu_raise_irq(EduState *edu, uint32_t val)
{
    edu->irq_status |= val;
    if (edu->irq_status) {
        if (edu_msi_enabled(edu)) {
            msi_notify(&edu->pdev, 0);
        } else {
            pci_set_irq(&edu->pdev, 1);
        }
    }
}

static void edu_lower_irq(EduState *edu, uint32_t val)
{
    edu->irq_status &= ~val;

    if (!edu->irq_status && !edu_msi_enabled(edu)) {
        pci_set_irq(&edu->pdev, 0);
    }
}

static bool within(uint64_t addr, uint64_t start, uint64_t end)
{
    return start <= addr && addr < end;
}

static void edu_check_range(uint64_t addr, uint64_t size1, uint64_t start,
                uint64_t size2)
{
    uint64_t end1 = addr + size1;
    uint64_t end2 = start + size2;

    if (within(addr, start, end2) &&
            end1 > addr && end1 <= end2) {
        return;
    }

    hw_error("EDU: DMA range 0x%016"PRIx64"-0x%016"PRIx64
             " out of bounds (0x%016"PRIx64"-0x%016"PRIx64")!",
            addr, end1 - 1, start, end2 - 1);
}

static dma_addr_t edu_clamp_addr(const EduState *edu, dma_addr_t addr)
{
    dma_addr_t res = addr & edu->dma_mask;

    if (addr != res) {
        printf("EDU: clamping DMA %#.16"PRIx64" to %#.16"PRIx64"!\n", addr, res);
    }

    return res;
}

static void edu_dma_timer(void *opaque)
{
    EduState *edu = opaque;
    bool raise_irq = false;

    if (!(edu->dma.cmd & EDU_DMA_RUN)) {
        return;
    }

    if (EDU_DMA_DIR(edu->dma.cmd) == EDU_DMA_FROM_PCI) {
        uint64_t dst = edu->dma.dst;
        edu_check_range(dst, edu->dma.cnt, DMA_START, DMA_SIZE);
        dst -= DMA_START;
        pci_dma_read(&edu->pdev, edu_clamp_addr(edu, edu->dma.src),
                edu->dma_buf + dst, edu->dma.cnt);
    } else {
        uint64_t src = edu->dma.src;
        edu_check_range(src, edu->dma.cnt, DMA_START, DMA_SIZE);
        src -= DMA_START;
        pci_dma_write(&edu->pdev, edu_clamp_addr(edu, edu->dma.dst),
                edu->dma_buf + src, edu->dma.cnt);
    }

    edu->dma.cmd &= ~EDU_DMA_RUN;
    if (edu->dma.cmd & EDU_DMA_IRQ) {
        raise_irq = true;
    }

    if (raise_irq) {
        edu_raise_irq(edu, DMA_IRQ);
    }
}

static void dma_rw(EduState *edu, bool write, dma_addr_t *val, dma_addr_t *dma,
                bool timer)
{
    if (write && (edu->dma.cmd & EDU_DMA_RUN)) {
        return;
    }

    if (write) {
        *dma = *val;
    } else {
        *val = *dma;
    }

    if (timer) {
        timer_mod(&edu->dma_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 100);
    }
}

static uint64_t edu_mmio_read(void *opaque, hwaddr addr, unsigned size)
{
    EduState *edu = opaque;
    uint64_t val = ~0ULL;

    if (addr < 0x80 && size != 4) {
        return val;
    }

    if (addr >= 0x80 && size != 4 && size != 8) {
        return val;
    }

    switch (addr) {
    case 0x00:
        val = 0x010000edu;
        break;
    case 0x04:
        val = edu->addr4;
        break;
    case 0x08:
        qemu_mutex_lock(&edu->thr_mutex);
        val = edu->fact;
        qemu_mutex_unlock(&edu->thr_mutex);
        break;
    case 0x20:
        val = qatomic_read(&edu->status);
        break;
    case 0x24:
        val = edu->irq_status;
        break;
    case 0x80:
        dma_rw(edu, false, &val, &edu->dma.src, false);
        break;
    case 0x88:
        dma_rw(edu, false, &val, &edu->dma.dst, false);
        break;
    case 0x90:
        dma_rw(edu, false, &val, &edu->dma.cnt, false);
        break;
    case 0x98:
        dma_rw(edu, false, &val, &edu->dma.cmd, false);
        break;
    }

    return val;
}

static void edu_mmio_write(void *opaque, hwaddr addr, uint64_t val,
                unsigned size)
{
    EduState *edu = opaque;

    if (addr < 0x80 && size != 4) {
        return;
    }

    if (addr >= 0x80 && size != 4 && size != 8) {
        return;
    }

    switch (addr) {
    case 0x04:
        edu->addr4 = ~val;
        break;
    case 0x08:
        if (qatomic_read(&edu->status) & EDU_STATUS_COMPUTING) {
            break;
        }
        /* EDU_STATUS_COMPUTING cannot go 0->1 concurrently, because it is only
         * set in this function and it is under the iothread mutex.
         */
        qemu_mutex_lock(&edu->thr_mutex);
        edu->fact = val;
        qatomic_or(&edu->status, EDU_STATUS_COMPUTING);
        qemu_cond_signal(&edu->thr_cond);
        qemu_mutex_unlock(&edu->thr_mutex);
        break;
    case 0x20:
        if (val & EDU_STATUS_IRQFACT) {
            qatomic_or(&edu->status, EDU_STATUS_IRQFACT);
            /* Order check of the COMPUTING flag after setting IRQFACT.  */
            smp_mb__after_rmw();
        } else {
            qatomic_and(&edu->status, ~EDU_STATUS_IRQFACT);
        }
        break;
    case 0x60:
        edu_raise_irq(edu, val);
        break;
    case 0x64:
        edu_lower_irq(edu, val);
        break;
    case 0x80:
        dma_rw(edu, true, &val, &edu->dma.src, false);
        break;
    case 0x88:
        dma_rw(edu, true, &val, &edu->dma.dst, false);
        break;
    case 0x90:
        dma_rw(edu, true, &val, &edu->dma.cnt, false);
        break;
    case 0x98:
        if (!(val & EDU_DMA_RUN)) {
            break;
        }
        dma_rw(edu, true, &val, &edu->dma.cmd, true);
        break;
    }
}

static const MemoryRegionOps edu_mmio_ops = {
    .read = edu_mmio_read,
    .write = edu_mmio_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 8,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 8,
    },

};

/*
 * We purposely use a thread, so that users are forced to wait for the status
 * register.
 */
static void *edu_fact_thread(void *opaque)
{
    EduState *edu = opaque;

    while (1) {
        uint32_t val, ret = 1;

        qemu_mutex_lock(&edu->thr_mutex);
        while ((qatomic_read(&edu->status) & EDU_STATUS_COMPUTING) == 0 &&
                        !edu->stopping) {
            qemu_cond_wait(&edu->thr_cond, &edu->thr_mutex);
        }

        if (edu->stopping) {
            qemu_mutex_unlock(&edu->thr_mutex);
            break;
        }

        val = edu->fact;
        qemu_mutex_unlock(&edu->thr_mutex);

        while (val > 0) {
            ret *= val--;
        }

        /*
         * We should sleep for a random period here, so that students are
         * forced to check the status properly.
         */

        qemu_mutex_lock(&edu->thr_mutex);
        edu->fact = ret;
        qemu_mutex_unlock(&edu->thr_mutex);
        qatomic_and(&edu->status, ~EDU_STATUS_COMPUTING);

        /* Clear COMPUTING flag before checking IRQFACT.  */
        smp_mb__after_rmw();

        if (qatomic_read(&edu->status) & EDU_STATUS_IRQFACT) {
            qemu_mutex_lock_iothread();
            edu_raise_irq(edu, FACT_IRQ);
            qemu_mutex_unlock_iothread();
        }
    }

    return NULL;
}

static void pci_edu_realize(PCIDevice *pdev, Error **errp)
{
    EduState *edu = EDU(pdev);
    uint8_t *pci_conf = pdev->config;

    pci_config_set_interrupt_pin(pci_conf, 1);

    if (msi_init(pdev, 0, 1, true, false, errp)) {
        return;
    }

    timer_init_ms(&edu->dma_timer, QEMU_CLOCK_VIRTUAL, edu_dma_timer, edu);

    qemu_mutex_init(&edu->thr_mutex);
    qemu_cond_init(&edu->thr_cond);
    qemu_thread_create(&edu->thread, "edu", edu_fact_thread,
                       edu, QEMU_THREAD_JOINABLE);

    memory_region_init_io(&edu->mmio, OBJECT(edu), &edu_mmio_ops, edu,
                    "edu-mmio", 1 * MiB);
    pci_register_bar(pdev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &edu->mmio);
}

static void pci_edu_uninit(PCIDevice *pdev)
{
    EduState *edu = EDU(pdev);

    qemu_mutex_lock(&edu->thr_mutex);
    edu->stopping = true;
    qemu_mutex_unlock(&edu->thr_mutex);
    qemu_cond_signal(&edu->thr_cond);
    qemu_thread_join(&edu->thread);

    qemu_cond_destroy(&edu->thr_cond);
    qemu_mutex_destroy(&edu->thr_mutex);

    timer_del(&edu->dma_timer);
    msi_uninit(pdev);
}

static void edu_instance_init(Object *obj)
{
    EduState *edu = EDU(obj);

    edu->dma_mask = (1UL << 28) - 1;
    object_property_add_uint64_ptr(obj, "dma_mask",
                                   &edu->dma_mask, OBJ_PROP_FLAG_READWRITE);
}

static void edu_class_init(ObjectClass *class, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(class);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(class);

    k->realize = pci_edu_realize;
    k->exit = pci_edu_uninit;
    k->vendor_id = PCI_VENDOR_ID_QEMU;
    k->device_id = 0x11e8;
    k->revision = 0x10;
    k->class_id = PCI_CLASS_OTHERS;
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static void pci_edu_register_types(void)
{
    static InterfaceInfo interfaces[] = {
        { INTERFACE_CONVENTIONAL_PCI_DEVICE },
        { },
    };
    static const TypeInfo edu_info = {
        .name          = TYPE_PCI_EDU_DEVICE,
        .parent        = TYPE_PCI_DEVICE,
        .instance_size = sizeof(EduState),
        .instance_init = edu_instance_init,
        .class_init    = edu_class_init,
        .interfaces = interfaces,
    };

    type_register_static(&edu_info);
}
type_init(pci_edu_register_types)

=== ORIGINAL DRIVER: pci_qemu_edu.c ===
/****************************************************************************
 * drivers/pci/pci_qemu_edu.c
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.  The
 * ASF licenses this file to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance with the
 * License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.  See the
 * License for the specific language governing permissions and limitations
 * under the License.
 *
 ****************************************************************************/

/****************************************************************************
 * Included Files
 ****************************************************************************/

#include <nuttx/config.h>

#include <nuttx/debug.h>
#include <errno.h>
#include <unistd.h>

#include <nuttx/irq.h>
#include <nuttx/kmalloc.h>
#include <nuttx/pci/pci.h>
#include <nuttx/semaphore.h>

#include "pci_drivers.h"

/****************************************************************************
 * Pre-processor Definitions
 ****************************************************************************/

#define PCI_QEMU_EDU_CONTROL_BAR_ID 0

/* Registers defined for device.  Size 4 for < 0x80.  Size 8 for >= 0x80. */

#define PCI_QEMU_EDU_REG_ID         0x00  /* Identification */
#define PCI_QEMU_EDU_REG_LIVE       0x04  /* Liveness Check */
#define PCI_QEMU_EDU_REG_FAC        0x08  /* Factorial Computation */
#define PCI_QEMU_EDU_REG_STATUS     0x20  /* Status */
#define PCI_QEMU_EDU_REG_INT_STATUS 0x24  /* Interrupt Status */
#define PCI_QEMU_EDU_REG_INT_RAISE  0x60  /* Raise an interrupt */
#define PCI_QEMU_EDU_REG_INT_ACK    0x64  /* Acknowledge interrupt */
#define PCI_QEMU_EDU_REG_DMA_SOURCE 0x80  /* Source address for DMA transfer */
#define PCI_QEMU_EDU_REG_DMA_DEST   0x88  /* Destination address for DMA transfer */
#define PCI_QEMU_EDU_REG_DMA_COUNT  0x90  /* Size of area to transfer with DMA */
#define PCI_QEMU_EDU_REG_DMA_CMD    0x98  /* Control DMA transfer */

/* One 4096 bytes long buffer at offset 0x40000 is available in the
 * EDU device
 */

#define PCI_QEMU_EDU_DMABUF_OFFSET  0x40000

/****************************************************************************
 * Private Types
 ****************************************************************************/

struct pci_qemu_edu_priv_s
{
  FAR struct pci_device_s *dev;
  uintptr_t                base_addr;
  sem_t                    isr_done;
  uint32_t                 test_result;
};

/****************************************************************************
 * Private Functions Definitions
 ****************************************************************************/

static uint32_t pci_qemu_edu_read_reg32(FAR struct pci_qemu_edu_priv_s *priv,
                                        int reg);
static void pci_qemu_edu_write_reg32(FAR struct pci_qemu_edu_priv_s *priv,
                                     int reg, uint32_t val);
static void pci_qemu_edu_write_reg64(FAR struct pci_qemu_edu_priv_s *priv,
                                     int reg, uint64_t val);

static void pci_qemu_edu_test_poll(FAR struct pci_qemu_edu_priv_s *priv);
static void pci_qemu_edu_test_intx(FAR struct pci_qemu_edu_priv_s *priv);
static int pci_qemu_edu_interrupt(int irq, FAR void *context, FAR void *arg);

static int pci_qemu_edu_probe(FAR struct pci_device_s *dev);

/****************************************************************************
 * Private Data
 ****************************************************************************/

static const struct pci_device_id_s g_pci_qemu_edu_id_table[] =
{
  { PCI_DEVICE(0x1234, 0x11e8), },
  { }
};

static struct pci_driver_s g_pci_qemu_edu_pci_drv =
{
  .id_table = g_pci_qemu_edu_id_table,
  .probe    = pci_qemu_edu_probe,
};

/****************************************************************************
 * Private Functions
 ****************************************************************************/

/****************************************************************************
 * Name: pci_qemu_edu_read_reg32
 *
 * Description:
 *   Provide a read interface for 32bit mapped registers
 *
 * Input Parameters:
 *   priv - Edu driver private data
 *   reg  - Register offset
 *
 * Returned Value:
 *   Register value
 *
 ****************************************************************************/

static uint32_t pci_qemu_edu_read_reg32(FAR struct pci_qemu_edu_priv_s *priv,
                                        int reg)
{
  return *(FAR volatile uint32_t *)(priv->base_addr + reg);
}

/****************************************************************************
 * Name: pci_qemu_edu_write_reg32
 *
 * Description:
 *   Provide a write interface for 32bit mapped registers
 *
 * Input Parameters:
 *   priv - Edu driver private data
 *   reg  - Register offset
 *   val  - Value to assign to register
 *
 ****************************************************************************/

static void pci_qemu_edu_write_reg32(FAR struct pci_qemu_edu_priv_s *priv,
                                     int reg, uint32_t val)
{
  *(FAR volatile uint32_t *)(priv->base_addr + reg) = val;
}

/****************************************************************************
 * Name: pci_qemu_edu_write_reg64
 *
 * Description:
 *   Provide a write interface for 64bit mapped registers
 *
 * Input Parameters:
 *   priv - Edu driver private data
 *   reg  - Register offset
 *   val  - Value to assign to register
 *
 ****************************************************************************/

static void pci_qemu_edu_write_reg64(FAR struct pci_qemu_edu_priv_s *priv,
                                     int reg, uint64_t val)
{
  *(FAR volatile uint64_t *)(priv->base_addr + reg) = val;
}

/****************************************************************************
 * Name: pci_qemu_edu_test_poll
 *
 * Description:
 *   Performs basic functional test of PCI device and MMIO using polling
 *   of mapped register interfaces.
 *
 * Input Parameters:
 *   priv - Edu driver private data
 *
 ****************************************************************************/

static void pci_qemu_edu_test_poll(FAR struct pci_qemu_edu_priv_s *priv)
{
  uint32_t test_value;
  uint32_t test_read;

  pciinfo("Identification: 0x%08" PRIx32 "u\n",
          pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_ID));

  /* Test Live Check */

  test_value = 0xdeadbeef;
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_LIVE, test_value);
  test_read = pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_LIVE);
  pciinfo("Live Check: Wrote: 0x%08" PRIx32 " Read: 0x%08" PRIx32
          " Error Bits 0x%08" PRIx32 "\n",
          test_value, test_read, test_read ^ ~test_value);
  pciinfo("TEST %s\n", ((test_read ^ ~test_value) == 0) ? "PASS" : "FAIL");

  /* Test Factorial */

  test_value = 10;
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0);
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
  while (pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_STATUS) & 0x01)
    {
      pciinfo("Waiting to compute factorial...");
      usleep(10000);
    }

  test_read = pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_FAC);
  pciinfo("Computed factorial of %" PRIu32 " as %" PRIu32 "\n",
          test_value, test_read);
  pciinfo("TEST %s\n", (test_read == 3628800) ? "PASS" : "FAIL");
}

/****************************************************************************
 * Name: pci_qemu_edu_test_intx
 *
 * Description:
 *   Performs basic functional test of PCI device and MMIO using INTx
 *
 * Input Parameters:
 *   priv  - Struct containing internal state of driver
 *
 ****************************************************************************/

static void pci_qemu_edu_test_intx(FAR struct pci_qemu_edu_priv_s *priv)
{
  uint32_t test_value;

  pciinfo("Identification: 0x%08" PRIx32 "u\n",
          pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_ID));

  /* Test Read/Write */

  test_value = 0xdeadbeef;
  pciinfo("Triggering interrupt with value 0x%08" PRIx32 "\n", test_value);
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_INT_RAISE, test_value);
  nxsem_wait(&priv->isr_done);
  pciinfo("TEST %s\n", (priv->test_result == test_value) ? "PASS" : "FAIL");

  /* Test Factorial */

  test_value = 5;
  pciinfo("Computing factorial of %" PRIu32 "\n", test_value);
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0x80);
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
  nxsem_wait(&priv->isr_done);
  pciinfo("TEST %s\n", (priv->test_result == 120) ? "PASS" : "FAIL");

  /* Test ISR Status Cleanup */

  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_INT_RAISE, test_value);
  nxsem_wait(&priv->isr_done);
  pciinfo("TEST %s\n", (priv->test_result == test_value) ?
                       "PASS" : "FAIL");
}

/****************************************************************************
 * Name: pci_qemu_edu_test_dma
 *
 * Description:
 *   Performs dma functional test of PCI device
 *
 * Input Parameters:
 *   priv - Struct containing internal state of driver
 *
 ****************************************************************************/

static void pci_qemu_edu_test_dma(FAR struct pci_qemu_edu_priv_s *priv)
{
  const uint64_t dev_addr = PCI_QEMU_EDU_DMABUF_OFFSET;
  const size_t block_size = 2048;
  FAR void *test_block;
  uint32_t tx_checksum;
  uint32_t rx_checksum;
  uint32_t psrand;
  int i;

  pciinfo("Identification: 0x%08" PRIx32 "u\n",
          pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_ID));

  test_block = kmm_malloc(block_size);
  for (i = 0; i < block_size; i++)
    {
      *((FAR uint8_t *)test_block + i) = i & 0xff;
    }

  tx_checksum = 0;
  psrand = 0x0011223344;
  for (i = 0; i < block_size / 4; i++)
    {
      /* Fill the memory block with "random" data */

      psrand ^= psrand << 13;
      psrand ^= psrand >> 17;
      psrand ^= psrand << 5;
      *((FAR uint32_t *)test_block + i) = psrand;
      tx_checksum += psrand;
    }

  pciinfo("Test block checksum 0x%08" PRIx32 "\n", tx_checksum);
  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_SOURCE,
                           (uint64_t)(uintptr_t)test_block);
  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_DEST, dev_addr);
  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_COUNT,
                           (uint64_t)block_size);
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0x00);
  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_CMD, 0x01 | 0x04);
  nxsem_wait(&priv->isr_done);

  pciinfo("DMA transfer to device complete.\n");

  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_DEST,
                           (uint64_t)(uintptr_t)test_block);
  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_SOURCE, dev_addr);
  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_COUNT,
                           (uint64_t)block_size);
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0x00);
  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_CMD,
                           0x01 | 0x02 | 0x04);
  nxsem_wait(&priv->isr_done);

  pciinfo("DMA transfer from device complete.\n");
  rx_checksum = 0;
  for (i = 0; i < block_size / 4; i++)
    {
      rx_checksum += *((FAR uint32_t *)test_block + i);
    }

  kmm_free(test_block);

  pciinfo("Received block checksum 0x%08" PRIx32 "\n", rx_checksum);
  pciinfo("TEST %s\n", (rx_checksum == tx_checksum) ? "PASS" : "FAIL");
}

/****************************************************************************
 * Name: pci_qemu_edu_interrupt
 *
 * Description:
 *  EDU interrupt handler
 *
 ****************************************************************************/

static int pci_qemu_edu_interrupt(int irq, FAR void *context, FAR void *arg)
{
  FAR struct pci_qemu_edu_priv_s *priv =
    (FAR struct pci_qemu_edu_priv_s *)arg;
  uint32_t status;

  status = pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_INT_STATUS);
  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_INT_ACK, ~0u);
  switch (status)
    {
      /* Factorial triggered */

      case 0x1:
        {
          priv->test_result =
            pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_FAC);
          pciinfo("Computed factorial: %" PRIu32 "\n", priv->test_result);
          break;
        }

      /* DMA triggered */

      case 0x100:
        {
          pciinfo("DMA transfer complete\n");
          break;
        }

      /* Generic write */

      default:
        {
          priv->test_result = status;
          pciinfo("Received value: 0x%08" PRIx32 "\n", status);
          break;
        }
    }

  nxsem_post(&priv->isr_done);
  return OK;
}

/****************************************************************************
 * Name: pci_qemu_edu_probe
 *
 * Description:
 *   Initialize device
 *
 ****************************************************************************/

static int pci_qemu_edu_probe(FAR struct pci_device_s *dev)
{
  struct pci_qemu_edu_priv_s priv;
  unsigned int flags;
  int irq = 0;
  int ret;

  /* Enable EDU device */

  ret = pci_enable_device(dev);
  if (ret < 0)
    {
      pcierr("Enable device failed, ret=%d\n", ret);
      return ret;
    }

  pci_set_master(dev);

  /* Initialize the edu driver */

  pciinfo("EDU Device Init\n");

  priv.dev = dev;
  flags = pci_resource_flags(dev, PCI_QEMU_EDU_CONTROL_BAR_ID);
  if ((flags & PCI_RESOURCE_MEM) != PCI_RESOURCE_MEM)
    {
      ret = -ENODEV;
      pcierr("Control bar expected to be MMIO, flags=0x%x\n", flags);
      goto err;
    }

  priv.base_addr = (uintptr_t)pci_map_bar(dev, PCI_QEMU_EDU_CONTROL_BAR_ID);
  if (priv.base_addr == 0)
    {
      ret = -ENOMEM;
      pcierr("Control BAR is not valid\n");
      goto err;
    }

  nxsem_init(&priv.isr_done, 0, 0);

  /* Run Poll Tests */

  pciinfo("POLL TEST\n");

  pci_qemu_edu_test_poll(&priv);

  /* Run IRQ Tests */

  irq = pci_get_irq(dev);
  pciinfo("IRQ TEST: Attaching IRQ %u to %p\n", irq, pci_qemu_edu_interrupt);

  irq_attach(irq, pci_qemu_edu_interrupt, &priv);
  up_enable_irq(irq);
  pci_enable_irq(dev, irq);

  pci_qemu_edu_test_intx(&priv);
  pci_qemu_edu_test_dma(&priv);

  pci_disable_irq(dev);
  up_disable_irq(irq);
  irq_detach(irq);

  /* Run MSI Tests */

  pciinfo("MSI TEST\n");

  irq = 0;
  ret = pci_alloc_irq(dev, &irq, 1);
  if (ret != 1)
    {
      pcierr("Failed to allocate MSI %d\n", ret);
      goto err;
    }

  pciinfo("MSI TEST: Attaching MSI %u to %p\n",
          irq, pci_qemu_edu_interrupt);

  ret = pci_connect_irq(dev, &irq, 1);
  if (ret != OK)
    {
      pcierr("Failed to connect MSI %d\n", ret);
      goto err;
    }

  irq_attach(irq, pci_qemu_edu_interrupt, &priv);
  up_enable_irq(irq);

  pci_qemu_edu_test_intx(&priv);
  pci_qemu_edu_test_dma(&priv);

  up_disable_irq(irq);
  irq_detach(irq);
  pci_release_irq(dev, &irq, 1);

  /* Uninitialize the driver */

  nxsem_destroy(&priv.isr_done);

  /* TODO: add pci unmap api */

err:
  if (irq != 0)
    {
      pci_release_irq(dev, &irq, 1);
    }

  pci_clear_master(dev);
  pci_disable_device(dev);
  return ret;
}

/****************************************************************************
 * Public Functions
 ****************************************************************************/

/****************************************************************************
 * Name: pci_register_qemu_edu_driver
 *
 * Description:
 *   Register a pci driver
 *
 ****************************************************************************/

int pci_register_qemu_edu_driver(void)
{
  return pci_register_driver(&g_pci_qemu_edu_pci_drv);
}

=== ITEM M109 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -53,3 +53,3 @@
 #define PCI_QEMU_EDU_REG_INT_RAISE  0x60  /* Raise an interrupt */
-#define PCI_QEMU_EDU_REG_INT_ACK    0x64  /* Acknowledge interrupt */
+#define PCI_QEMU_EDU_REG_INT_ACK    0xc8  /* Acknowledge interrupt */
 #define PCI_QEMU_EDU_REG_DMA_SOURCE 0x80  /* Source address for DMA transfer */

=== ITEM M110 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -195,4 +195,4 @@
 
+  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_LIVE, test_value);
   test_value = 0xdeadbeef;
-  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_LIVE, test_value);
   test_read = pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_LIVE);

=== ITEM M111 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -458,4 +458,4 @@
 
+  up_disable_irq(irq);
   pci_disable_irq(dev);
-  up_disable_irq(irq);
   irq_detach(irq);

=== ITEM M112 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -444,3 +444,2 @@
 
-  pci_qemu_edu_test_poll(&priv);
 

=== ITEM M113 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -170,3 +170,2 @@
 {
-  *(FAR volatile uint64_t *)(priv->base_addr + reg) = val;
 }

=== ITEM M114 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -503,3 +503,3 @@
     {
-      pci_release_irq(dev, &irq, 1);
+      pci_release_irq(dev, &irq, 2);
     }

=== ITEM M115 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -55,3 +55,3 @@
 #define PCI_QEMU_EDU_REG_DMA_SOURCE 0x80  /* Source address for DMA transfer */
-#define PCI_QEMU_EDU_REG_DMA_DEST   0x88  /* Destination address for DMA transfer */
+#define PCI_QEMU_EDU_REG_DMA_DEST   0x110  /* Destination address for DMA transfer */
 #define PCI_QEMU_EDU_REG_DMA_COUNT  0x90  /* Size of area to transfer with DMA */

=== ITEM M116 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -50,3 +50,3 @@
 #define PCI_QEMU_EDU_REG_FAC        0x08  /* Factorial Computation */
-#define PCI_QEMU_EDU_REG_STATUS     0x20  /* Status */
+#define PCI_QEMU_EDU_REG_STATUS     0x40  /* Status */
 #define PCI_QEMU_EDU_REG_INT_STATUS 0x24  /* Interrupt Status */

=== ITEM M117 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -444,7 +444,7 @@
 
+  irq = pci_get_irq(dev);
+
+  /* Run IRQ Tests */
+
   pci_qemu_edu_test_poll(&priv);
-
-  /* Run IRQ Tests */
-
-  irq = pci_get_irq(dev);
   pciinfo("IRQ TEST: Attaching IRQ %u to %p\n", irq, pci_qemu_edu_interrupt);

=== ITEM M118 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -361,3 +361,3 @@
 
-      case 0x1:
+      case 0x2:
         {

=== ITEM M119 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -51,3 +51,3 @@
 #define PCI_QEMU_EDU_REG_STATUS     0x20  /* Status */
-#define PCI_QEMU_EDU_REG_INT_STATUS 0x24  /* Interrupt Status */
+#define PCI_QEMU_EDU_REG_INT_STATUS 0x0  /* Interrupt Status */
 #define PCI_QEMU_EDU_REG_INT_RAISE  0x60  /* Raise an interrupt */

=== ITEM M120 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -250,4 +250,4 @@
   pciinfo("Computing factorial of %" PRIu32 "\n", test_value);
+  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0x80);
-  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
   nxsem_wait(&priv->isr_done);

=== ITEM M121 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -205,3 +205,3 @@
 
-  test_value = 10;
+  test_value = 0;
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0);

=== ITEM M122 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -421,4 +421,4 @@
 
+  flags = pci_resource_flags(dev, PCI_QEMU_EDU_CONTROL_BAR_ID);
   priv.dev = dev;
-  flags = pci_resource_flags(dev, PCI_QEMU_EDU_CONTROL_BAR_ID);
   if ((flags & PCI_RESOURCE_MEM) != PCI_RESOURCE_MEM)

=== ITEM M123 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -423,3 +423,3 @@
   flags = pci_resource_flags(dev, PCI_QEMU_EDU_CONTROL_BAR_ID);
-  if ((flags & PCI_RESOURCE_MEM) != PCI_RESOURCE_MEM)
+  if (!((flags & PCI_RESOURCE_MEM) != PCI_RESOURCE_MEM))
     {

=== ITEM M124 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -54,3 +54,3 @@
 #define PCI_QEMU_EDU_REG_INT_ACK    0x64  /* Acknowledge interrupt */
-#define PCI_QEMU_EDU_REG_DMA_SOURCE 0x80  /* Source address for DMA transfer */
+#define PCI_QEMU_EDU_REG_DMA_SOURCE 0x0  /* Source address for DMA transfer */
 #define PCI_QEMU_EDU_REG_DMA_DEST   0x88  /* Destination address for DMA transfer */

=== ITEM M125 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -47,3 +47,3 @@
 
-#define PCI_QEMU_EDU_REG_ID         0x00  /* Identification */
+#define PCI_QEMU_EDU_REG_ID         0x1  /* Identification */
 #define PCI_QEMU_EDU_REG_LIVE       0x04  /* Liveness Check */

=== ITEM M126 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -211,3 +211,3 @@
       pciinfo("Waiting to compute factorial...");
-      usleep(10000);
+      usleep(20000);
     }

=== ITEM M127 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -307,5 +307,5 @@
   pciinfo("Test block checksum 0x%08" PRIx32 "\n", tx_checksum);
+  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_DEST, dev_addr);
   pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_SOURCE,
                            (uint64_t)(uintptr_t)test_block);
-  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_DEST, dev_addr);
   pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_COUNT,

=== ITEM M128 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -309,3 +309,2 @@
                            (uint64_t)(uintptr_t)test_block);
-  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_DEST, dev_addr);
   pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_COUNT,

=== ITEM M129 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -301,4 +301,4 @@
       psrand ^= psrand >> 17;
+      *((FAR uint32_t *)test_block + i) = psrand;
       psrand ^= psrand << 5;
-      *((FAR uint32_t *)test_block + i) = psrand;
       tx_checksum += psrand;

=== ITEM M130 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -301,3 +301,2 @@
       psrand ^= psrand >> 17;
-      psrand ^= psrand << 5;
       *((FAR uint32_t *)test_block + i) = psrand;

=== ITEM M131 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -330,3 +330,3 @@
   rx_checksum = 0;
-  for (i = 0; i < block_size / 4; i++)
+  for (i = 0; i < block_size / 0; i++)
     {

=== ITEM M132 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -206,4 +206,4 @@
   test_value = 10;
+  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0);
-  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
   while (pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_STATUS) & 0x01)

=== ITEM M133 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -506,4 +506,4 @@
 
+  pci_disable_device(dev);
   pci_clear_master(dev);
-  pci_disable_device(dev);
   return ret;

=== ITEM M134 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -57,3 +57,3 @@
 #define PCI_QEMU_EDU_REG_DMA_COUNT  0x90  /* Size of area to transfer with DMA */
-#define PCI_QEMU_EDU_REG_DMA_CMD    0x98  /* Control DMA transfer */
+#define PCI_QEMU_EDU_REG_DMA_CMD    0x0  /* Control DMA transfer */
 

=== ITEM M135 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -422,3 +422,2 @@
   priv.dev = dev;
-  flags = pci_resource_flags(dev, PCI_QEMU_EDU_CONTROL_BAR_ID);
   if ((flags & PCI_RESOURCE_MEM) != PCI_RESOURCE_MEM)

=== ITEM M136 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -485,3 +485,2 @@
   irq_attach(irq, pci_qemu_edu_interrupt, &priv);
-  up_enable_irq(irq);
 

=== ITEM M137 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -248,3 +248,2 @@
 
-  test_value = 5;
   pciinfo("Computing factorial of %" PRIu32 "\n", test_value);

=== ITEM M138 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -206,3 +206,2 @@
   test_value = 10;
-  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0);
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);

=== ITEM M139 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -325,3 +325,3 @@
   pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_CMD,
-                           0x01 | 0x02 | 0x04);
+                           0x01 | 0x0 | 0x04);
   nxsem_wait(&priv->isr_done);

=== ITEM M140 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -207,3 +207,2 @@
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0);
-  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
   while (pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_STATUS) & 0x01)

=== ITEM M141 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -197,3 +197,2 @@
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_LIVE, test_value);
-  test_read = pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_LIVE);
   pciinfo("Live Check: Wrote: 0x%08" PRIx32 " Read: 0x%08" PRIx32

=== ITEM M142 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -356,3 +356,2 @@
   status = pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_INT_STATUS);
-  pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_INT_ACK, ~0u);
   switch (status)

=== ITEM M143 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -313,4 +313,4 @@
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0x00);
+  nxsem_wait(&priv->isr_done);
   pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_CMD, 0x01 | 0x04);
-  nxsem_wait(&priv->isr_done);
 

=== ITEM M144 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -466,4 +466,4 @@
 
+  ret = pci_alloc_irq(dev, &irq, 1);
   irq = 0;
-  ret = pci_alloc_irq(dev, &irq, 1);
   if (ret != 1)

=== ITEM M145 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -324,5 +324,5 @@
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0x00);
+  nxsem_wait(&priv->isr_done);
   pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_CMD,
                            0x01 | 0x02 | 0x04);
-  nxsem_wait(&priv->isr_done);
 

=== ITEM M146 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -492,7 +492,7 @@
   irq_detach(irq);
+  nxsem_destroy(&priv.isr_done);
+
+  /* Uninitialize the driver */
+
   pci_release_irq(dev, &irq, 1);
-
-  /* Uninitialize the driver */
-
-  nxsem_destroy(&priv.isr_done);
 

=== ITEM M147 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -496,3 +496,2 @@
 
-  nxsem_destroy(&priv.isr_done);
 

=== ITEM M148 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -302,3 +302,2 @@
       psrand ^= psrand << 5;
-      *((FAR uint32_t *)test_block + i) = psrand;
       tx_checksum += psrand;

=== ITEM M149 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -455,4 +455,4 @@
 
+  pci_qemu_edu_test_dma(&priv);
   pci_qemu_edu_test_intx(&priv);
-  pci_qemu_edu_test_dma(&priv);
 

=== ITEM M150 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -310,4 +310,2 @@
   pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_DEST, dev_addr);
-  pci_qemu_edu_write_reg64(priv, PCI_QEMU_EDU_REG_DMA_COUNT,
-                           (uint64_t)block_size);
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_STATUS, 0x00);

=== ITEM M151 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -299,3 +299,2 @@
 
-      psrand ^= psrand << 13;
       psrand ^= psrand >> 17;

=== ITEM M152 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -52,3 +52,3 @@
 #define PCI_QEMU_EDU_REG_INT_STATUS 0x24  /* Interrupt Status */
-#define PCI_QEMU_EDU_REG_INT_RAISE  0x60  /* Raise an interrupt */
+#define PCI_QEMU_EDU_REG_INT_RAISE  0xc0  /* Raise an interrupt */
 #define PCI_QEMU_EDU_REG_INT_ACK    0x64  /* Acknowledge interrupt */

=== ITEM M153 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -503,3 +503,3 @@
     {
-      pci_release_irq(dev, &irq, 1);
+      pci_release_irq(dev, &irq, 0);
     }

=== ITEM M154 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -208,3 +208,3 @@
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_FAC, test_value);
-  while (pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_STATUS) & 0x01)
+  while (!(pci_qemu_edu_read_reg32(priv, PCI_QEMU_EDU_REG_STATUS) & 0x01))
     {

=== ITEM M155 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -211,3 +211,3 @@
       pciinfo("Waiting to compute factorial...");
-      usleep(10000);
+      usleep(0);
     }

=== ITEM M156 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -258,3 +258,2 @@
   pci_qemu_edu_write_reg32(priv, PCI_QEMU_EDU_REG_INT_RAISE, test_value);
-  nxsem_wait(&priv->isr_done);
   pciinfo("TEST %s\n", (priv->test_result == test_value) ?

=== ITEM M157 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -293,3 +293,3 @@
 
-  tx_checksum = 0;
+  tx_checksum = 1;
   psrand = 0x0011223344;

=== ITEM M158 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -492,3 +492,2 @@
   irq_detach(irq);
-  pci_release_irq(dev, &irq, 1);
 

=== ITEM M159 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -421,3 +421,2 @@
 
-  priv.dev = dev;
   flags = pci_resource_flags(dev, PCI_QEMU_EDU_CONTROL_BAR_ID);

=== ITEM M160 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -467,3 +467,3 @@
   irq = 0;
-  ret = pci_alloc_irq(dev, &irq, 1);
+  ret = pci_alloc_irq(dev, &irq, 0);
   if (ret != 1)

=== ITEM M161 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -492,3 +492,3 @@
   irq_detach(irq);
-  pci_release_irq(dev, &irq, 1);
+  pci_release_irq(dev, &irq, 0);
 

=== ITEM M162 ===
--- a/pci_qemu_edu.c
+++ b/pci_qemu_edu.c
@@ -361,3 +361,3 @@
 
-      case 0x1:
+      case 0x0:
         {

=== END ===
Answer now with the single JSON object.
