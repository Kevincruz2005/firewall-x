#ifndef FIREWALL_QNX_NIC_H
#define FIREWALL_QNX_NIC_H

/* e1000 backend for the fw_hw_* interface. Called only through qnx_hardware.c. */

#include "qnx_hardware.h"

bool fw_nic_claim(struct fw_hardware *hardware);
bool fw_nic_prepare(struct fw_hardware *hardware, unsigned pages);
bool fw_nic_busy(const struct fw_hardware *hardware);
bool fw_nic_attest(struct fw_hardware *hardware);
bool fw_nic_transfer(struct fw_hardware *hardware, unsigned index, uint32_t bytes,
                     bool to_memory);
void fw_nic_retire(struct fw_hardware *hardware, const struct fw_recovery_inventory *inventory,
                   struct fw_hw_retirement *result);
bool fw_nic_contain(struct fw_hardware *hardware);
bool fw_nic_release(struct fw_hardware *hardware);

#endif
