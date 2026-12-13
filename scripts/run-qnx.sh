#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'run-qnx: %s\n' "$1" >&2
    exit 2
}

resolve_image() {
    local path=$1
    local absolute
    [[ -f "$path" && -r "$path" && -s "$path" ]] || fail "expected a readable, nonempty regular image: $path"
    IFS= read -r -d '' absolute < <(realpath -ez -- "$path") || fail "cannot resolve image: $path"
    [[ "$absolute" != *$'\n'* ]] || fail 'image paths must be on one line'
    printf '%s' "$absolute"
}

[[ -n ${QNX_IFS:-} ]] || fail 'set QNX_IFS to a licensed x86-64 QNX 8 IFS image'
ifs=$(resolve_image "$QNX_IFS")
accel=${QNX_ACCEL:-tcg}
case "$accel" in
    tcg) cpu=max ;;
    kvm)
        [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || fail 'KVM requires readable and writable /dev/kvm'
        cpu=host
        ;;
    *) fail 'QNX_ACCEL must be tcg or kvm' ;;
esac

seconds=${QNX_TIMEOUT_SECONDS:-90}
if [[ ! "$seconds" =~ ^[1-9][0-9]{0,2}$ ]] || (( seconds > 300 )); then
    fail 'QNX_TIMEOUT_SECONDS must be an integer from 1 through 300'
fi
ram_mib=${QNX_RAM_MIB:-1024}
if [[ ! "$ram_mib" =~ ^[1-9][0-9]{2,3}$ ]] || (( ram_mib < 128 || ram_mib > 4096 )); then
    fail 'QNX_RAM_MIB must be an integer from 128 through 4096'
fi

edu_count=${QNX_EDU_COUNT:-1}
[[ "$edu_count" == 1 || "$edu_count" == 2 ]] || fail 'QNX_EDU_COUNT must be 1 or 2'

command -v qemu-system-x86_64 >/dev/null || fail 'qemu-system-x86_64 is required'
command -v timeout >/dev/null || fail 'GNU timeout is required'

# QNX_NIC_PORTS=GUEST:HOST adds an e1000 on a UDP socket: QEMU binds GUEST on
# 127.0.0.1 and exchanges frames with HOST.
nic_ports=${QNX_NIC_PORTS:-}
if [[ -n "$nic_ports" ]]; then
    [[ "$nic_ports" =~ ^([1-9][0-9]{3,4}):([1-9][0-9]{3,4})$ ]] &&
        (( BASH_REMATCH[1] <= 65535 && BASH_REMATCH[2] <= 65535 )) ||
        fail 'QNX_NIC_PORTS must be GUEST:HOST UDP ports'
fi

machine=pc-q35-8.2
if [[ "$edu_count" == 2 || -n "$nic_ports" ]]; then
    # SMMUMAN rejects the emulator's ACPI DMAR table when the second function is
    # added to the default q35 machine and accepts it with the unused SATA
    # controller removed. The cause is not established.
    machine+=,sata=off
fi

args=(
    -no-user-config -nodefaults
    -machine "$machine" -accel "$accel" -cpu "$cpu"
    -smp 1 -m "$ram_mib"
    -device intel-iommu -device edu
    -display none -serial stdio -monitor none
    -nic none -no-reboot
    -snapshot -kernel "$ifs"
)
if [[ "$edu_count" == 2 ]]; then
    args+=(-device edu)
fi
if [[ -n "$nic_ports" ]]; then
    args+=(
        -netdev "dgram,id=wire,local.type=inet,local.host=127.0.0.1,local.port=${nic_ports%%:*},remote.type=inet,remote.host=127.0.0.1,remote.port=${nic_ports#*:}"
        -device e1000,netdev=wire
    )
fi
if [[ -n ${QNX_VTD_TRACE:-} ]]; then
    [[ "$QNX_VTD_TRACE" == /* && "$QNX_VTD_TRACE" != *[,$'\n']* && ! -e "$QNX_VTD_TRACE" && ! -L "$QNX_VTD_TRACE" ]] ||
        fail 'QNX_VTD_TRACE must be a new absolute path without commas or newlines'
    # The interrupt scenarios also need each device's interrupt message. There is
    # no narrower trace event; the harness keeps only the interrupt lines. This
    # must stay before the options below: the last -trace decides the log file.
    if [[ -n ${QNX_MSI_TRACE:-} ]]; then
        args+=(-trace enable=memory_region_ops_write)
    fi
    args+=(
        -trace 'enable=vtd_iotlb_page_*'
        -trace 'enable=vtd_inv_desc_iotlb_*'
        -trace 'enable=vtd_iotlb_reset'
        -trace 'enable=vtd_switch_address_space'
        -trace "enable=vtd_dmar_*,file=$QNX_VTD_TRACE"
    )
fi
if [[ -n ${QNX_QMP_SOCKET:-} ]]; then
    [[ "$QNX_QMP_SOCKET" == /* && "$QNX_QMP_SOCKET" != *[,$'\n']* && ! -e "$QNX_QMP_SOCKET" ]] ||
        fail 'QNX_QMP_SOCKET must be a new absolute path without commas or newlines'
    args+=(-qmp "unix:$QNX_QMP_SOCKET,server=on,wait=off")
fi
if [[ -n ${QNX_DISK:-} ]]; then
    disk=$(resolve_image "$QNX_DISK")
    [[ "$disk" == *.vmdk ]] || fail 'QNX_DISK must be a trusted local VMDK image'
    # QEMU's comma-delimited drive parser represents a literal comma as two commas.
    disk=${disk//,/,,}
    args+=(-drive "file=$disk,format=vmdk,if=ide")
fi

exec timeout --kill-after=5s "${seconds}s" qemu-system-x86_64 "${args[@]}"
