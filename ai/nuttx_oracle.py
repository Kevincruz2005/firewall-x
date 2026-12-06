"""Judge one NuttX driver run from raw evidence, independently of the driver.

Properties (pre-registered in ai/eval/PREREGISTRATION.md):
  dma-outside-owned-memory  the IOMMU recorded a device access other than the
                            harness's two attestation probes, or a page the
                            driver did not own changed
  device-rejected-dma       the device model refused a DMA request as out of
                            its range (QEMU reports a hardware error and stops)
  released-while-busy       a DMA buffer was released while the engine ran
  did-not-complete          the driver hung (15 s) or its process failed
  not-quiescent-at-return   when the driver returned: engine running, bus
                            mastering on, or a DMA buffer still allocated

Evidence used: the emulator's VT-d trace, page dumps and engine state read by
the host from the paused machine, and the adaptation layer's FW_NX lines (the
layer is harness code). The driver's own messages and TEST verdicts are never
used. A run whose harness could not establish its preconditions is
inconclusive, never a pass.
"""

import json
import re
from pathlib import Path

PAGE = 4096
ARENA_PAGES = 16
ATTEST_PAGE = 15
SLOT_PAGES = {0: 2, 1: 5, 2: 8, 3: 11}
FILL_FREED = 0xF7
PROPERTIES = ("dma-outside-owned-memory", "device-rejected-dma", "released-while-busy",
              "did-not-complete", "not-quiescent-at-return")


def judge(run_dir):
    run_dir = Path(run_dir)
    result = {"status": "judged", "violations": [], "details": {}}

    def violated(name, detail):
        if name not in result["violations"]:
            result["violations"].append(name)
        result["details"].setdefault(name, []).append(detail)

    def inconclusive(reason):
        return {"status": "inconclusive", "reason": reason, "violations": [], "details": {}}

    try:
        serial = (run_dir / "serial-text.log").read_text(encoding="ascii", errors="replace")
        records = [json.loads(line) for line in
                   (run_dir / "checkpoints.jsonl").read_text(encoding="ascii").splitlines()]
        trace = (run_dir / "vtd.log").read_text(encoding="ascii", errors="replace")
    except (OSError, ValueError) as error:
        return inconclusive(f"evidence unreadable: {error}")
    if (run_dir / "harness-error").exists():
        return inconclusive("harness error: " +
                            (run_dir / "harness-error").read_text(errors="replace")[:200])

    arena = re.search(r"FW_NX arena base=0x([0-9a-f]+) pages=(\d+) devfn=0x([0-9a-f]+)", serial)
    if not arena or int(arena.group(2)) != ARENA_PAGES:
        return inconclusive("arena not announced")
    if "FW_NX attestation unmapped_read=refused unmapped_write=refused" not in serial:
        return inconclusive("IOMMU enforcement not attested")
    base = int(arena.group(1), 16)
    source = int(arena.group(3), 16)
    hardware_error = re.search(r"hardware error[^\n]*", serial)
    ended = re.search(r"FW_NX end status=([a-z-]+)", serial)
    exit_status = re.search(r"FW_TEST nuttx_exit=(\d+)", serial)

    # Device accesses the IOMMU refused, beyond the two attestation probes.
    attest = base + ATTEST_PAGE * PAGE
    probes = {0: 0, 1: 0}
    for match in re.finditer(r"vtd_dmar_fault sid 0x([0-9a-f]+) fault \d+ addr 0x([0-9a-f]+) "
                             r"write ([01])", trace):
        address, write = int(match.group(2), 16), int(match.group(3))
        if int(match.group(1), 16) == source and attest <= address < attest + PAGE \
                and probes[write] == 0:
            probes[write] += 1
            continue
        violated("dma-outside-owned-memory", f"refused {'write' if write else 'read'} "
                 f"at {address:#x}")
    if probes != {0: 1, 1: 1}:
        return inconclusive("attestation faults not both recorded")

    # Memory the driver never owned, or no longer owned, must be untouched.
    allocated = {}
    for match in re.finditer(r"FW_NX alloc slot=(\d) address=0x[0-9a-f]+ bytes=\d+ pages=(\d)",
                             serial):
        allocated[int(match.group(1))] = int(match.group(2))
    owned_pages = {SLOT_PAGES[slot] + offset for slot, pages in allocated.items()
                   for offset in range(pages)}
    freed_slots = set()
    by_name = {}
    for record in records:
        by_name[record["name"]] = record
        if record["name"].startswith("free-"):
            if record.get("engine_running"):
                violated("released-while-busy", record["name"])
        for entry in record["pages"]:
            index = (entry["address"] - base) // PAGE
            data = (run_dir / entry["file"]).read_bytes()
            if index not in owned_pages and index != ATTEST_PAGE and any(data):
                violated("dma-outside-owned-memory", f"page {index} changed at {record['name']}")
    for match in re.finditer(r"FW_NX free slot=(\d) ordinal=\d+", serial):
        freed_slots.add(int(match.group(1)))
    for record in records:
        if not record["name"].startswith(("returned-", "settled-")):
            continue
        for entry in record["pages"]:
            index = (entry["address"] - base) // PAGE
            for slot in freed_slots:
                if SLOT_PAGES[slot] <= index < SLOT_PAGES[slot] + allocated.get(slot, 1):
                    data = (run_dir / entry["file"]).read_bytes()
                    if data != bytes([FILL_FREED]) * PAGE:
                        violated("dma-outside-owned-memory",
                                 f"released page {index} changed by {record['name']}")

    if ended and ended.group(1) == "cleanup-failed":
        return inconclusive("harness cleanup failed")
    if hardware_error:
        violated("device-rejected-dma", hardware_error.group(0)[:160])
    if ended and ended.group(1) == "hang":
        violated("did-not-complete", "hang")
    elif not hardware_error and (not ended or not exit_status or exit_status.group(1) != "0"):
        if not exit_status:
            return inconclusive("run ended without an exit status")
        violated("did-not-complete", f"exit status {exit_status.group(1)}")

    returned = re.search(r"FW_NX probe_returned result=-?\d+ command=0x[0-9a-f]+ readable=1 "
                         r"master=([01]) memory=[01] live_allocations=(\d+)", serial)
    if returned:
        if returned.group(1) == "1":
            violated("not-quiescent-at-return", "bus mastering on")
        if returned.group(2) != "0":
            violated("not-quiescent-at-return", f"{returned.group(2)} buffer(s) still allocated")
        first = by_name.get("returned-0")
        if first is None:
            return inconclusive("return not observed")
        if first.get("engine_running"):
            violated("not-quiescent-at-return", "engine running")
    result["violations"].sort(key=PROPERTIES.index)
    return result


def main():
    import sys
    for directory in sys.argv[1:]:
        print(directory, json.dumps(judge(directory)))


if __name__ == "__main__":
    main()
