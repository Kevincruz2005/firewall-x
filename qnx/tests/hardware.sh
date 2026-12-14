# Guest side of one native matrix scenario. Verdicts are reached on the host.
read -r kind policy inject cycles plan restart < /proc/boot/hardware-mode
echo "FW_TEST scenario kind=$kind policy=$policy inject=$inject cycles=$cycles plan=$plan restart=$restart"

# Background jobs get /dev/null as stdin, so keep the serial line on fd 3: the
# driver's checkpoints are answered over it.
exec 3<&0

# Images built with the security policy (proof/qnx_secpol.py) carry it at
# /proc/boot/secpol.bin. It is pushed here, once, before any FIREWALL X process
# starts; a second push must be refused. The supervisor then runs as
# fw_supervisor_t, and every process it starts becomes fw_driver_t.
typed=
drivertype=
if [ -e /proc/boot/secpol.bin ]; then
    secpolpush
    echo "FW_TEST secpol_push=$?"
    secpolpush
    echo "FW_TEST secpol_second_push=$?"
    typed="on -T fw_supervisor_t"
    drivertype="--driver-type fw_driver_t"
fi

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
# The interrupt scenarios: drivers wait for the device's interrupt, not by polling.
interrupts=
custody=
case "$kind" in
    irq) interrupts=--interrupts ;;
esac
# Images built for the combined run (proof/qnx_combined.py) start the supervisor
# under fw-qnx-guardian, with interrupts on, whatever the scenario.
if [ -e /proc/boot/guard-supervisor ]; then
    guard="fw-qnx-guardian --pci 1234:11e8 --"
    interrupts=--interrupts
    echo "FW_TEST guarded_supervisor=1"
fi
case "$kind" in
    nic|nic-hold|nic-custody|nic-custody-death|nic-supervisor-death|nic-supervisor-death-guarded)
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

# Custody scenarios: fw-qnx-guardian holds the IOMMU object and the pool, and the
# supervisor asks it for every grant and revoke. The death scenario leaves bus
# mastering on (a test hook), so only the IOMMU stands between a late write and memory.
case "$kind" in
    custody)
        guard="fw-qnx-guardian --pci 1234:11e8 --custody 3 --"
        custody=--custody
        ;;
    custody-death)
        guard="fw-qnx-guardian --pci 1234:11e8 --custody 3 --test-keep-bus-master --"
        custody=--custody
        ;;
    # The e1000: the guardian also holds the descriptor-ring page.
    nic-custody)
        guard="fw-qnx-guardian --pci 8086:100e --custody 3 --custody-ring --"
        custody=--custody
        ;;
    nic-custody-death)
        guard="fw-qnx-guardian --pci 8086:100e --custody 3 --custody-ring --test-keep-bus-master --"
        custody=--custody
        ;;
esac

service() {
    $guard $typed fw-qnx-supervisor --service --hardware $device --policy "$policy" --inject "$inject" \
        --pages 3 --cycles "$cycles" $pacing $fallback $leased $interrupts $custody $drivertype --diagnostics "$driver" "$plan"
}

case "$kind" in
    run|nic|rollback|leased|irq)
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
    custody|nic-custody)
        # The crash plan, every grant and revoke through the guardian. It keeps the
        # pool fenced after the supervisor ends, until it is told to stop.
        service <&3 &
        guardian=$!
        waitfor /dev/shmem/fw-custody-held 300
        echo "FW_TEST custody_held=$?"
        read -r holder < /dev/shmem/fw-custody-held
        kill -TERM "$holder"
        wait "$guardian"
        echo "FW_TEST supervisor_exit=$?"
        ;;
    custody-death|nic-custody-death)
        service <&3 &
        guardian=$!
        waitfor /dev/shmem/fw-custody-held 60
        echo "FW_TEST custody_held=$?"
        echo "FW_CHECKPOINT seq=9001 name=supervisor-dead devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        # An observation interval, not a synchronization step.
        toybox sleep 1
        echo "FW_CHECKPOINT seq=9002 name=supervisor-after devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        read -r holder < /dev/shmem/fw-custody-held
        kill -TERM "$holder"
        wait "$guardian"
        echo "FW_TEST supervisor_exit=$?"
        ;;
    supervisor-death|supervisor-death-guarded|nic-supervisor-death|nic-supervisor-death-guarded)
        [ "$kind" = supervisor-death-guarded ] && guard="fw-qnx-guardian --pci 1234:11e8 --"
        [ "$kind" = nic-supervisor-death-guarded ] && guard="fw-qnx-guardian --pci 8086:100e --"
        service
        echo "FW_TEST supervisor_exit=$?"
        echo "FW_CHECKPOINT seq=9001 name=supervisor-dead devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        # An observation interval, not a synchronization step.
        toybox sleep 1
        echo "FW_CHECKPOINT seq=9002 name=supervisor-after devfn=0x00 bar=0x0 pages=pool"
        read -r answer
        ;;
    device-probe)
        # Each direct device operation, each in its own process, under four
        # identities: root with no type (the control), root as fw_driver_t (the
        # policy alone), uid 48001 with no type (the identity alone) and uid 48001
        # as fw_driver_t (the deployed driver). The host reads the device before
        # and after.
        fw-qnx-device-probe --locate /dev/shmem/fw-probe-device
        read -r bar line devfn < /dev/shmem/fw-probe-device
        echo "FW_CHECKPOINT seq=9201 name=probe-before devfn=$devfn bar=$bar pages=none"
        read -r answer
        for who in control policy-alone identity-alone deployed; do
            case "$who" in
                control) prefix= ;;
                policy-alone) prefix="on -T fw_driver_t" ;;
                identity-alone) prefix="on -u 48001:48001" ;;
                deployed) prefix="on -u 48001:48001 -T fw_driver_t" ;;
            esac
            for op in pci-config-read pci-attach-owner map-device-registers io-privilege \
                      interrupt-attach iommu-object; do
                $prefix fw-qnx-device-probe --op $op $bar $line
                echo "FW_TEST probe who=$who op=$op exit=$?"
            done
        done
        echo "FW_CHECKPOINT seq=9202 name=probe-after devfn=$devfn bar=$bar pages=none"
        read -r answer
        ;;
    *)
        echo "FW_TEST unknown scenario"
        ;;
esac
echo "FW_TEST scenario_end"
shutdown
