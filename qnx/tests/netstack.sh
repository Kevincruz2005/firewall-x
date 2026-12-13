# Guest side of one stock network stack run. The host judges it.
# QNX's io-sock with devs-em receives numbered frames through SMMUMAN, then is
# killed; the host looks at the card and memory before and after.
read -r mode < /proc/boot/netstack-mode
pipe &
waitfor /dev/pipe 5
random &
waitfor /dev/random 5
echo "FW_NET scenario mode=$mode"
stack="io-sock -o config=/etc/io-sock.conf -m phy -m pci -d em"
if [ "$mode" = guarded ]; then
    # io-sock daemonizes; the guardian follows it through the death notification.
    fw-qnx-guardian --pci 8086:100e -- $stack &
else
    $stack
fi
waitfor /dev/socket 10
n=0
while ! ifconfig em0 >/dev/null 2>&1 && [ $n -lt 40 ]; do toybox sleep 1; n=$((n+1)); done
echo "FW_NET attach_wait_s=$n"
ifconfig em0 10.0.2.15/24 up
echo "FW_NET ifconfig_status=$?"
# Let frames arrive through the IOMMU before the stack is killed.
toybox sleep 4
slog2info | toybox grep -E 'qnx\.smmu=|Connected to smmuman|em0: added to devs-em' | toybox sed 's/.*  /FW_NET slog /'
echo "FW_NET ready"
read -r answer
echo "FW_NET killing"
read -r answer
slay -9 io-sock
# An observation interval with frames still arriving; the host does not pause it.
toybox sleep 2
echo "FW_NET stack_processes=$(pidin -f n | toybox grep -c io-sock)"
echo "FW_NET killed"
read -r answer
echo "FW_NET scenario_end"
shutdown
