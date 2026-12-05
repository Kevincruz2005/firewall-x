# Guest side of one native matrix scenario. Verdicts are reached on the host.
read -r kind policy inject cycles plan < /proc/boot/hardware-mode
echo "FW_TEST scenario kind=$kind policy=$policy inject=$inject cycles=$cycles plan=$plan"

service() {
    fw-qnx-supervisor --service --hardware --policy "$policy" --inject "$inject" \
        --pages 3 --cycles "$cycles" --diagnostics /proc/boot/fw-qnx-edu-driver "$plan"
}

case "$kind" in
    run)
        service
        echo "FW_TEST supervisor_exit=$?"
        ;;
    concurrent)
        stop=/dev/shmem/fw-workload-stop
        log=/dev/shmem/fw-workload.log
        fw-qnx-edu-workload "$stop" > "$log" 2>&1 &
        workload=$!
        toybox sleep 1
        service
        echo "FW_TEST supervisor_exit=$?"
        : > "$stop"
        wait "$workload"
        echo "FW_TEST workload_exit=$?"
        toybox cat "$log"
        ;;
    hold)
        service <&0 &
        supervisor=$!
        toybox sleep 6
        kill -0 "$supervisor"
        echo "FW_TEST hold_alive=$?"
        on -u 48001:48001 /proc/boot/fw-qnx-edu-driver --expect-denied
        echo "FW_TEST outsider_exit=$?"
        echo "FW_CHECKPOINT seq=9001 name=held devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        ;;
    supervisor-death)
        service
        echo "FW_TEST supervisor_exit=$?"
        echo "FW_CHECKPOINT seq=9001 name=supervisor-dead devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        toybox sleep 1
        echo "FW_CHECKPOINT seq=9002 name=supervisor-after devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        ;;
    *)
        echo "FW_TEST unknown scenario"
        ;;
esac
echo "FW_TEST scenario_end"
shutdown
