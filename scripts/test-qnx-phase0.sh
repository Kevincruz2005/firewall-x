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
accel=${QNX_ACCEL:-tcg}
printf 'Private QNX logs in %s (accel=%s)\n' "$run_dir" "$accel"
{
    printf 'commit=%s\n' "$(git rev-parse HEAD)"
    printf 'dirty_files=%s\n' "$(git status --porcelain | wc -l)"
    printf 'accel=%s\n' "$accel"
    qemu-system-x86_64 --version | head -1
    sha256sum "$1"
} > "$run_dir/environment.txt"

status=0
python3 -m proof.qnx_harness "$1" "$run_dir" --accel "$accel" \
    --seconds "${QNX_TIMEOUT_SECONDS:-60}" --abort-pattern '^FW_P0 result=failed' || status=$?
grep -E '^(FW_P0|FW_CHECKPOINT_TIMEOUT|QNX_PHASE0_)' "$run_dir/serial-text.log" || true
if (( status != 0 )); then
    printf 'QNX harness exited %d. See %s\n' "$status" "$run_dir" >&2
    exit "$status"
fi
if ! grep -q '^QNX_PHASE0_RECOVERY exit=0$' "$run_dir/serial-text.log"; then
    printf 'Recovery checks did not pass in the guest. See %s\n' "$run_dir" >&2
    exit 1
fi

if ! python3 -m proof.qnx_phase0_oracle "$run_dir" > "$run_dir/oracle.json"; then
    printf 'Phase 0 verdict FAILED. See %s/oracle.json\n' "$run_dir" >&2
    grep -B2 '"passed": false' "$run_dir/oracle.json" >&2 || cat "$run_dir/oracle.json" >&2
    exit 1
fi
printf 'Phase 0 native checks passed: %s checks. Verdict in %s/oracle.json\n' \
    "$(grep -c '"check":' "$run_dir/oracle.json")" "$run_dir"
