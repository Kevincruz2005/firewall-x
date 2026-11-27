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

QNX_IFS="$1" QNX_DISK= QNX_VTD_TRACE="$run_dir/vtd.log" \
    bash scripts/run-qnx.sh 2>&1 | tee "$run_dir/serial.log"

tr -d '\r' < "$run_dir/serial.log" > "$run_dir/serial-text.log"
grep -Eq '^QNX_PHASE0_OS sysname=QNX release=8\.0(\.[0-9]+)? machine=' "$run_dir/serial-text.log"
grep -Eq '^QNX_PHASE0_EDU 1234:11e8 bdf=[[:xdigit:]]{2}:[[:xdigit:]]{2}\.[[:xdigit:]]$' "$run_dir/serial-text.log"
grep -Fxq 'QNX_PHASE0_SMMUMAN client connected' "$run_dir/serial-text.log"
grep -Eq '^QNX_PHASE0_ATTACHMENT result=[01]$' "$run_dir/serial-text.log"
grep -Fxq 'QNX_PHASE0_MAP bytes=4096' "$run_dir/serial-text.log"
grep -Fxq 'QNX_PHASE0_UNMAP accepted' "$run_dir/serial-text.log"
grep -Fxq 'QNX_PHASE0_RECOVERY exit=0' "$run_dir/serial-text.log"
grep -Fxq 'QNX_PHASE0_PROBE exit=0' "$run_dir/serial-text.log"
grep -Fxq 'vtd_dmar_enable enable 1' "$run_dir/vtd.log"
printf '%s\n' 'QNX guest boot, PCI enumeration and VT-d initialization passed.'
