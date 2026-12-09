# Guest side of one drop-in guardian run. The host judges it.
# The unmodified NuttX EDU driver is killed by its adaptation layer while the device
# is writing into the driver's page; the host then looks at that page twice.
read -r mode < /proc/boot/dropin-mode
echo "FW_TEST dropin mode=$mode"
guard=""
[ "$mode" = guarded ] && guard="fw-qnx-guardian --pci 1234:11e8 --"
$guard fw-nuttx-edu-dropin killed-in-dma
echo "FW_TEST owner_exit=$?"
if read -r target < /dev/shmem/nx-dying; then
    echo "FW_CHECKPOINT seq=9001 name=owner-dead $target"
    read -r answer
    # An observation interval, not a synchronization step.
    toybox sleep 1
    echo "FW_CHECKPOINT seq=9002 name=owner-after $target"
    read -r answer
else
    echo "FW_TEST dying_target_missing"
fi
echo "FW_TEST scenario_end"
shutdown
