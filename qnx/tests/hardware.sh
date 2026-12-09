# Guest side of one native matrix scenario. Verdicts are reached on the host.
read -r kind policy inject cycles plan restart < /proc/boot/hardware-mode
echo "FW_TEST scenario kind=$kind policy=$policy inject=$inject cycles=$cycles plan=$plan restart=$restart"

# Background jobs get /dev/null as stdin, so keep the serial line on fd 3: the
# driver's checkpoints are answered over it.
exec 3<&0

# Restart pacing is off unless the mode line carries LIMIT:BASE_MS:CAP_MS.
pacing=
# Only the guarded scenario runs the supervisor under fw-qnx-guardian.
guard=
case "$restart" in
    [0-9]*:[0-9]*:[0-9]*)
        limit=${restart%%:*}
        rest=${restart#*:}
        pacing="--restart-limit $limit --restart-backoff ${rest%%:*}:${rest#*:}"
        ;;
esac
echo "FW_TEST pacing=${pacing:-none}"

# The network scenarios run the same service with the e1000 backend and driver.
device=
driver=/proc/boot/fw-qnx-edu-driver
# The rollback scenarios start a faulty update of the EDU driver. "rollback" falls
# back to the known-good driver, "rollback-hold" to the faulty one again, and
# "update-hold" has no fallback.
fallback=
# The leased-pages scenarios map each lease into the driver instead of copying.
leased=
case "$kind" in
    leased) leased=--leased-pages ;;
    leased-stuck) leased="--leased-pages --lease-deadline-ms 1000" ;;
esac
case "$kind" in
    nic|nic-hold)
        device=--nic
        driver=/proc/boot/fw-qnx-nic-driver
        ;;
    rollback|rollback-hold|update-hold)
        driver=/proc/boot/fw-qnx-edu-driver-update
        ;;
esac
case "$kind" in
    rollback)
        fallback="--fallback-driver /proc/boot/fw-qnx-edu-driver --fallback-arg normal:${plan#*:}"
        ;;
    rollback-hold)
        fallback="--fallback-driver /proc/boot/fw-qnx-edu-driver-update --fallback-arg $plan"
        ;;
esac

service() {
    $guard fw-qnx-supervisor --service --hardware $device --policy "$policy" --inject "$inject" \
        --pages 3 --cycles "$cycles" $pacing $fallback $leased --diagnostics "$driver" "$plan"
}

case "$kind" in
    run|nic|rollback|leased)
        service
        echo "FW_TEST supervisor_exit=$?"
        ;;
    concurrent)
        stop=/dev/shmem/fw-workload-stop
        log=/dev/shmem/fw-workload.log
        fw-qnx-edu-workload "$stop" > "$log" 2>&1 &
        workload=$!
        for attempt in 1 2 3 4 5 6 7 8 9 10; do
            toybox grep -q '^FW_WL started' "$log" && break
            toybox sleep 1
        done
        # The workload's own device (00:02.0) is observed while the service runs
        # alongside it and again after the service has gone.
        echo "FW_CHECKPOINT seq=9101 name=workload-alongside devfn=0x10 bar=0x0 pages=none"
        read -r answer
        service
        echo "FW_TEST supervisor_exit=$?"
        echo "FW_CHECKPOINT seq=9102 name=workload-after-service devfn=0x10 bar=0x0 pages=none"
        read -r answer
        : > "$stop"
        wait "$workload"
        echo "FW_TEST workload_exit=$?"
        toybox cat "$log"
        ;;
    hold|nic-hold|rollback-hold|update-hold)
        service <&3 &
        supervisor=$!
        # No driver is left to share the serial line once the hold is announced.
        waitfor /dev/shmem/fw-held 60
        echo "FW_TEST hold_announced=$?"
        # An observation interval: let any pending transfer resolve before looking.
        toybox sleep 1
        kill -0 "$supervisor"
        echo "FW_TEST hold_alive=$?"
        # The EDU driver's outsider client touches only /dev/firewall, whatever the device.
        on -u 48001:48001 /proc/boot/fw-qnx-edu-driver --expect-denied
        echo "FW_TEST outsider_exit=$?"
        # The service's own report, read as any local process would; judged against the host.
        toybox cat /dev/firewall-status
        echo "FW_TEST status_read=$?"
        echo "FW_CHECKPOINT seq=9001 name=held devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        ;;
    leased-stuck)
        service <&3 &
        supervisor=$!
        # The supervisor announces its deadline revoke and waits for the host to look.
        waitfor /dev/shmem/fw-revoked 60
        echo "FW_TEST revoke_announced=$?"
        echo "FW_CHECKPOINT seq=9001 name=revoked-a devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        # An observation interval: a driver still able to write would change the page.
        toybox sleep 0.3
        echo "FW_CHECKPOINT seq=9002 name=revoked-b devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        : > /dev/shmem/fw-revoked-go
        wait "$supervisor"
        echo "FW_TEST supervisor_exit=$?"
        ;;
    ipc)
        service <&3 &
        supervisor=$!
        waitfor /dev/shmem/fw-gate-ready 20
        echo "FW_TEST gate_ready=$?"
        for identity in 48001:48001 48002:48002 0:0; do
            on -u "$identity" /proc/boot/fw-qnx-edu-driver --expect-denied
            echo "FW_TEST outsider identity=$identity exit=$?"
        done
        : > /dev/shmem/fw-gate-go
        wait "$supervisor"
        echo "FW_TEST supervisor_exit=$?"
        ;;
    supervisor-death|supervisor-death-guarded)
        [ "$kind" = supervisor-death-guarded ] && guard="fw-qnx-guardian --pci 1234:11e8 --"
        service
        echo "FW_TEST supervisor_exit=$?"
        echo "FW_CHECKPOINT seq=9001 name=supervisor-dead devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        # An observation interval, not a synchronization step.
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
