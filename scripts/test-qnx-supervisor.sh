#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]] || [[ $# == 2 && $2 != revocation && $2 != quiescence && $2 != replacement-startup ]]; then
    printf 'Usage: %s QNX_IFS [revocation|quiescence|replacement-startup]\n' "$0" >&2
    exit 2
fi

umask 077
log_root="$PWD/evidence/raw-local"
mkdir -p "$log_root"
run_dir=$(mktemp -d "$log_root/qnx-supervisor.XXXXXX")
printf 'Private QNX supervisor logs in %s\n' "$run_dir"

status=0
QNX_IFS="$1" QNX_DISK= QNX_RAM_MIB=192 QNX_VTD_TRACE= \
    QNX_TIMEOUT_SECONDS="${QNX_TIMEOUT_SECONDS:-25}" \
    bash scripts/run-qnx.sh > "$run_dir/serial.log" 2>&1 || status=$?
tr -d '\r' < "$run_dir/serial.log" > "$run_dir/serial-text.log"
if (( status != 0 )); then
    printf 'QNX launcher exited %d. See %s/serial.log\n' "$status" "$run_dir" >&2
    exit "$status"
fi

oracle_args=("$run_dir/serial-text.log")
if [[ $# == 2 ]]; then
    oracle_args+=("$2")
    if [[ $2 != replacement-startup ]]; then
        oracle_args+=(--require-backing)
    fi
fi
python3 -m proof.qnx_supervisor_oracle "${oracle_args[@]}" | tee "$run_dir/oracle.json"
