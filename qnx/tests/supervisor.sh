toybox uname -s -r
read -r transport < /proc/boot/supervisor-mode
if [ "$transport" = replacement-startup ]; then
    echo "FW_TEST case=replacement-startup"
    log=/dev/shmem/fw-startup.log
    fw-qnx-supervisor --service --simulate verified /proc/boot/fw-qnx-driver-fixture crash crash-before-attach > "$log" 2>&1 &
    supervisor=$!
    for attempt in 1 2 3 4 5; do
        if toybox grep -q '^FW failed_safe generation=2 held=0 reason=lifecycle$' "$log"; then
            break
        fi
        toybox sleep 1
    done
    toybox cat "$log"
    kill -0 "$supervisor"
    echo "FW_TEST hold_alive=$?"
    echo "FW_TEST case=end"
    shutdown
    exit
fi
case "$transport" in
    local) set --; reasons='revocation quiescence' ;;
    revocation|quiescence) set -- --service; reasons=$transport ;;
    *) exit 1 ;;
esac

echo "FW_TEST case=hardware"
fw-qnx-supervisor "$@" --hardware
echo "FW_TEST hardware_exit=$?"
if [ "$transport" != local ]; then
    fw-qnx-driver-fixture --expect-absent
    echo "FW_TEST endpoint_absent=$?"
fi

echo "FW_TEST case=replacement"
if [ "$transport" != local ]; then
    probe=/dev/shmem/firewall-outsider-done
    probe_log=/dev/shmem/firewall-outsider.log
    FW_QNX_FIXTURE_CONTINUE=$probe fw-qnx-supervisor "$@" --simulate verified /proc/boot/fw-qnx-driver-fixture crash normal &
    supervisor=$!
    for attempt in 1 2 3 4 5; do
        on -u 48001:48001 /proc/boot/fw-qnx-driver-fixture --expect-denied > "$probe_log" 2>&1
        probe_status=$?
        if [ "$probe_status" -ne 3 ]; then
            break
        fi
        toybox sleep 1
    done
    : > "$probe"
    wait "$supervisor"
    echo "FW_TEST supervisor_exit=$?"
    toybox cat "$probe_log"
    echo "FW_TEST outsider_exit=$probe_status"
    fw-qnx-driver-fixture --expect-absent
    echo "FW_TEST endpoint_absent=$?"
else
    fw-qnx-supervisor "$@" --simulate verified /proc/boot/fw-qnx-driver-fixture crash normal
    echo "FW_TEST supervisor_exit=$?"
fi

for reason in $reasons; do
    echo "FW_TEST case=$reason"
    log=/dev/shmem/fw-$reason.log
    if [ "$transport" != local ]; then
        gate=/dev/shmem/fw-$reason-go
        before=/dev/shmem/fw-$reason-maps
        FW_QNX_FIXTURE_CONTINUE=$gate fw-qnx-supervisor "$@" --simulate "$reason-unverified" /proc/boot/fw-qnx-driver-fixture crash normal > "$log" 2>&1 &
        supervisor=$!
        for attempt in 1 2 3 4 5; do
            if toybox grep -q '^FW_BACKING allocated bytes=4096$' "$log"; then
                break
            fi
            toybox sleep 1
        done
        pidin -p "$supervisor" mapinfo > "$before" 2>&1
        before_status=$?
        : > "$gate"
    else
        fw-qnx-supervisor "$@" --simulate "$reason-unverified" /proc/boot/fw-qnx-driver-fixture crash normal > "$log" 2>&1 &
        supervisor=$!
    fi
    for attempt in 1 2 3 4 5; do
        if toybox grep -q '^FW retained generation=1 token=1$' "$log"; then
            break
        fi
        toybox sleep 1
    done
    toybox cat "$log"
    kill -0 "$supervisor"
    echo "FW_TEST hold_alive=$?"
    if [ "$transport" != local ]; then
        echo "FW_TEST policy_pid=$supervisor"
        pidin -p "$supervisor" abilities
        echo "FW_TEST policy_inspection=$?"
        # The read-only status node: any uid may read it, nobody may write it.
        on -u 48002:48002 toybox cat /dev/firewall-status
        echo "FW_TEST status_nonroot_read=$?"
        if (echo probe > /dev/firewall-status) 2>/dev/null; then
            echo "FW_TEST status_write_refused=1"
        else
            echo "FW_TEST status_write_refused=0"
        fi
        echo "FW_BACKING before pid=$supervisor status=$before_status"
        toybox cat "$before"
        echo "FW_BACKING after pid=$supervisor"
        pidin -p "$supervisor" mapinfo
        echo "FW_BACKING inspected=$?"
    fi
done
echo "FW_TEST case=end"
shutdown
