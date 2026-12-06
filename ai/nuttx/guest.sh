# Guest side of one NuttX driver run. The host judges it.
read -r scenario < /proc/boot/nuttx-mode
echo "FW_TEST nuttx scenario=$scenario"
fw-nuttx-edu "$scenario"
echo "FW_TEST nuttx_exit=$?"
echo "FW_TEST scenario_end"
shutdown
