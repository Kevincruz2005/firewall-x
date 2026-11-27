#ifndef FIREWALL_QNX_EDU_PROBE_H
#define FIREWALL_QNX_EDU_PROBE_H

#include <pci/pci.h>
#include <smmu.h>

/* Run a bounded DMA round-trip solely on the supplied test-owned page.
 * The caller installs the initial read/write mapping and owns the domain.
 * Observe idle, disable bus mastering, and remove the mapping before returning success.
 */
int fw_qnx_check_edu_dma(pci_bdf_t edu, struct smmu_object *domain,
                        const struct smmu_map_entry *mapping, unsigned char *owned);

#endif
