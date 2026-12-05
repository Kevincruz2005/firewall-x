#ifndef FW_NUTTX_PCI_H
#define FW_NUTTX_PCI_H

#include <stdint.h>
#include <nuttx/config.h>

#define PCI_RESOURCE_MEM 0x00000200u

struct pci_device_s {
    uint16_t vendor;
    uint16_t device;
};

struct pci_device_id_s {
    uint16_t vendor;
    uint16_t device;
};

#define PCI_DEVICE(vend, dev) .vendor = (vend), .device = (dev)

struct pci_driver_s {
    FAR const struct pci_device_id_s *id_table;
    int (*probe)(FAR struct pci_device_s *dev);
};

int pci_register_driver(FAR struct pci_driver_s *drv);
int pci_enable_device(FAR struct pci_device_s *dev);
int pci_disable_device(FAR struct pci_device_s *dev);
void pci_set_master(FAR struct pci_device_s *dev);
void pci_clear_master(FAR struct pci_device_s *dev);
unsigned int pci_resource_flags(FAR struct pci_device_s *dev, int bar);
FAR void *pci_map_bar(FAR struct pci_device_s *dev, int bar);
int pci_get_irq(FAR struct pci_device_s *dev);
void pci_enable_irq(FAR struct pci_device_s *dev, int irq);
void pci_disable_irq(FAR struct pci_device_s *dev);
int pci_alloc_irq(FAR struct pci_device_s *dev, FAR int *irq, int num);
int pci_release_irq(FAR struct pci_device_s *dev, FAR int *irq, int num);
int pci_connect_irq(FAR struct pci_device_s *dev, FAR int *irq, int num);

#endif
