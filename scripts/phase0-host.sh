#!/usr/bin/env bash
set -euo pipefail

run() {
    printf '\n$'
    printf ' %q' "$@"
    printf '\n'
    local status=0
    "$@" || status=$?
    printf '[exit=%s]\n' "$status"
}

qemu_probe() {
    printf '%s\n' \
        '{"execute":"qmp_capabilities"}' \
        '{"execute":"query-status"}' \
        '{"execute":"query-kvm"}' \
        '{"execute":"query-pci"}' \
        '{"execute":"qom-list","arguments":{"path":"/machine/peripheral"}}' \
        '{"execute":"quit"}' | run "$@"
}

run date --iso-8601=seconds
run uname -srmo
run make doctor
run ls -l /dev/kvm
run cc --version
run python3 --version
run dpkg-query -W qemu-system-x86 qemu-utils 'qnx*'
run command -v qcc qconfig qnxsoftwarecenter
run find /opt /usr/local "$HOME" /mnt /media -maxdepth 5 \
    \( -name qnxsdp-env.sh -o -name qcc -o -name qconfig -o -iname '*softwarecenter*' \
    -o -name smmuman -o -name 'smmu-vtd*.so' -o -name 'libsmmu*' \
    -o -name '*.ifs' -o -name '*.qcow2' -o -name '*.vmdk' \) -print

if command -v qcc >/dev/null; then
    run qcc -V
fi
if [[ -n ${QNX_TARGET:-} && -d $QNX_TARGET ]]; then
    run find "$QNX_TARGET" -maxdepth 7 \
        \( -name 'libsmmu*' -o -name 'smmu*.h' -o -name smmuman -o -name 'smmu-vtd*.so' \
        -o -name 'libpci*' -o -name pci.h -o -name pci-server \) -print
fi

if command -v qemu-system-x86_64 >/dev/null; then
    for accel in tcg kvm; do
        qemu_probe timeout 10 qemu-system-x86_64 -machine "pc-q35-8.2,accel=$accel" \
            -m 128 -nodefaults -display none -nic none -monitor none -serial none \
            -device intel-iommu,id=iommu -device edu,id=edu -S -qmp stdio
    done
fi
