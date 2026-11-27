#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Usage: %s QNX_IFS\n' "$0" >&2
    exit 2
fi

umask 077
log_root="$PWD/evidence/raw-local"
mkdir -p "$log_root"
run_dir=$(mktemp -d "$log_root/qnx-phase0.XXXXXX")
printf 'Private QNX logs in %s\n' "$run_dir"

if QNX_IFS="$1" QNX_DISK= QNX_RAM_MIB=192 QNX_VTD_TRACE="$run_dir/vtd.log" \
    bash scripts/run-qnx.sh > "$run_dir/serial.log" 2>&1; then
    :
else
    status=$?
    printf 'QNX launcher exited %s. See %s/serial.log\n' "$status" "$run_dir" >&2
    exit "$status"
fi

tr -d '\r' < "$run_dir/serial.log" > "$run_dir/serial-text.log"
awk '/^QNX_PHASE0_/ && !/^QNX_PHASE0_SNAPSHOT /' "$run_dir/serial-text.log"

require_line() {
    if ! grep -Eq -- "$2" "$run_dir/$1"; then
        printf 'Missing Phase 0 evidence in %s/%s for pattern %s\n' "$run_dir" "$1" "$2" >&2
        exit 1
    fi
}

require_line serial-text.log '^QNX_PHASE0_OS sysname=QNX release=8\.0(\.[0-9]+)? machine='
require_line serial-text.log '^QNX_PHASE0_EDU 1234:11e8 bdf=[[:xdigit:]]{2}:[[:xdigit:]]{2}\.[[:xdigit:]]$'
require_line serial-text.log '^QNX_PHASE0_SMMUMAN client connected$'
require_line serial-text.log '^QNX_PHASE0_ATTACHMENT result=[01]$'
require_line serial-text.log '^QNX_PHASE0_MAP bytes=4096$'
require_line serial-text.log '^QNX_PHASE0_EDU idle$'
require_line serial-text.log '^QNX_PHASE0_BUS_MASTER disabled$'
require_line serial-text.log '^QNX_PHASE0_UNMAP accepted after bus mastering stopped$'
require_line serial-text.log '^QNX_PHASE0_RECOVERY exit=0$'
require_line serial-text.log '^QNX_PHASE0_PROBE exit=0$'
require_line vtd.log '^vtd_dmar_enable enable 1$'

if ! python3 -m proof.qnx_phase0_oracle "$run_dir" > "$run_dir/mapped-oracle.json"; then
    printf 'Mapped DMA byte verification failed. See %s/mapped-oracle.json and serial-text.log\n' "$run_dir" >&2
    exit 1
fi

edu_bdf=$(awk '/^QNX_PHASE0_EDU 1234:11e8 bdf=/ { sub(/^bdf=/, "", $3); print tolower($3); exit }' "$run_dir/serial-text.log")
if grep -Fq "Device $edu_bdf switching address space (iommu enabled=1)" "$run_dir/vtd.log"; then
    printf '%s\n' 'QEMU reported selecting VT-d translation for EDU.'
else
    printf '%s\n' 'QEMU reported global VT-d enable. EDU-specific translation was not observed.'
fi
printf '%s\n' 'QNX guest boot, global VT-d initialization and mapped EDU DMA byte verification passed.'
