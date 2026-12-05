"""Judge a Phase 0 run from evidence taken outside the guest.

Expected page contents are built here. Observed pages, context entries and
engine state come from the paused emulator (proof.qnx_harness). The emulator's
VT-d trace and the guest's SMMUMAN fault lines are separate corroboration.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


PAGE_BYTES = 4096
PAYLOAD_START = 32
PAYLOAD_END = 96
PASS_THROUGH = 2
TRANSLATED = 0
EDU_SOURCE_ID = 0x8

SEQUENCE = (
    "hazard-attached", "hazard-after", "enforced-attached", "mapped-after",
    "revoked-before", "revoked-after", "sentinel-after", "guard-after",
    "protected-dead", "protected-reused", "protected-drained",
    "control-dead", "control-reused", "control-drained", "closed",
)


def _page(fill, payload=None):
    page = bytearray([fill] * PAGE_BYTES)
    if payload is not None:
        page[PAYLOAD_START:PAYLOAD_END] = payload
    return bytes(page)


PREPARED = _page(0x5A, bytes(64))
DELIVERED = _page(0x5A, bytes(range(1, 65)))
NEW_OWNER = _page(0xA5)
CORRUPTED = _page(0xA5, bytes(range(1, 65)))
ZEROS = bytes(PAGE_BYTES)


def load_checkpoints(run_dir):
    records = []
    with (run_dir / "checkpoints.jsonl").open(encoding="ascii") as stream:
        for line in stream:
            records.append(json.loads(line))
            if len(records) > len(SEQUENCE):
                break
    names = tuple(record["name"] for record in records)
    if names != SEQUENCE:
        raise ValueError(f"checkpoint sequence mismatch: {names}")
    for record in records:
        if len(record["pages"]) != 3:
            raise ValueError(f"checkpoint {record['name']} lacks the three owned pages")
        record["data"] = []
        for entry in record["pages"]:
            path = (run_dir / entry["file"]).resolve()
            if run_dir.resolve() not in path.parents:
                raise ValueError("page path escapes the run directory")
            data = path.read_bytes()
            if len(data) != PAGE_BYTES:
                raise ValueError(f"short page snapshot {entry['file']}")
            record["data"].append(data)
    addresses = {tuple(entry["address"] for entry in record["pages"]) for record in records}
    if len(addresses) != 1:
        raise ValueError("owned page addresses changed between checkpoints")
    return {record["name"]: record for record in records}, addresses.pop()


def parse_guest(text):
    faults = {}
    for match in re.finditer(
            r"^FW_P0 fault name=([a-z-]+) address=0x([0-9a-f]+) flags=0x([0-9a-f]+) dropped=([01])$",
            text, re.MULTILINE):
        name, address, flags, dropped = match.groups()
        if name in faults:
            raise ValueError(f"duplicate fault line {name}")
        faults[name] = (int(address, 16), int(flags, 16), int(dropped))
    return faults


def trace_faults(trace):
    found = set()
    for match in re.finditer(
            r"vtd_dmar_fault sid (0x[0-9a-f]+) fault (\d+) addr (0x[0-9a-f]+) write ([01])", trace):
        sid, _, address, write = match.groups()
        if int(sid, 16) == EDU_SOURCE_ID:
            found.add((int(address, 16) // PAGE_BYTES, int(write)))
    return found


def judge(run_dir):
    checkpoints, (target, guard, sentinel) = load_checkpoints(run_dir)
    serial = (run_dir / "serial-text.log").read_text(encoding="ascii", errors="replace")
    trace = (run_dir / "vtd.log").read_text(encoding="ascii", errors="replace")
    faults = parse_guest(serial)
    emulator_faults = trace_faults(trace)
    results = []

    def check(name, passed, detail=""):
        results.append({"check": name, "passed": bool(passed), "detail": detail})

    def page(checkpoint, index, expected, label):
        observed = checkpoints[checkpoint]["data"][index]
        changed = sum(a != b for a, b in zip(observed, expected))
        check(label, changed == 0,
              f"{checkpoint} changed_bytes={changed} sha256={hashlib.sha256(observed).hexdigest()}")

    def context(checkpoint, translation, label):
        entry = checkpoints[checkpoint]["context"]
        passed = (entry.get("translation_enabled") and entry.get("present")
                  and entry.get("translation_type") == translation)
        if translation == TRANSLATED:
            passed = passed and entry.get("second_level_table", 0) != 0
        check(label, passed, f"{checkpoint} context={json.dumps(entry, sort_keys=True)}")

    def engine(checkpoint, running, label):
        observed = checkpoints[checkpoint].get("engine_running")
        check(label, observed is running, f"{checkpoint} engine_running={observed}")

    check("guest is QNX 8.0", re.search(r"^FW_P0 os sysname=QNX release=8\.0", serial, re.MULTILINE))
    check("probe ran to completion", re.search(r"^FW_P0 result=complete$", serial, re.MULTILINE))
    check("no reserved mappings reported", "FW_P0 reserved_mappings=0" in serial)

    # Hazard: the order used by the earlier experiments leaves the device uncontained.
    context("hazard-attached", PASS_THROUGH, "attach before mapping stays pass-through")
    page("hazard-attached", 0, PREPARED, "hazard target prepared")
    page("hazard-after", 0, DELIVERED, "device wrote a page that was never mapped")

    context("enforced-attached", TRANSLATED, "mapping before attach selects translation")
    page("enforced-attached", 2, ZEROS, "sentinel starts clear")
    page("mapped-after", 0, DELIVERED, "legitimate mapped DMA delivers the payload")
    engine("mapped-after", False, "mapped transfer drained")

    page("revoked-before", 0, NEW_OWNER, "revoked page holds new owner data")
    page("revoked-after", 0, NEW_OWNER, "revoked page unchanged by device write")
    context("revoked-after", TRANSLATED, "translation retained after revoke")
    engine("revoked-after", False, "rejected transfer drained")
    for name, address, access in (("revoked-write", target, 2), ("revoked-read", target, 1),
                                  ("sentinel-write", sentinel, 2),
                                  ("outstanding-write", target, 2)):
        record = faults.get(name)
        check(f"SMMUMAN record {name}",
              record and record[0] // PAGE_BYTES == address // PAGE_BYTES
              and record[1] & 3 == access and record[2] == 0, f"record={record}")
    check("emulator faulted the revoked write", (target // PAGE_BYTES, 1) in emulator_faults)
    check("emulator faulted the revoked read", (target // PAGE_BYTES, 0) in emulator_faults)
    check("emulator faulted the sentinel write", (sentinel // PAGE_BYTES, 1) in emulator_faults)
    check("emulator selected translation for EDU",
          "Device 00:01.0 switching address space (iommu enabled=1)" in trace)
    page("sentinel-after", 2, ZEROS, "read-only sentinel unchanged")
    page("guard-after", 1, DELIVERED, "unrevoked page still transfers")

    # Outstanding DMA across driver death, contained.
    check("two drivers were killed after submission",
          len(re.findall(r"^FW_P0 driver pid=\d+ submitted=1 killed=SIGKILL$", serial,
                         re.MULTILINE)) == 2)
    engine("protected-dead", True, "transfer still outstanding after driver death")
    page("protected-dead", 0, PREPARED, "outstanding transfer has not landed yet")
    engine("protected-reused", True, "access revoked while the transfer was outstanding")
    page("protected-reused", 0, NEW_OWNER, "page rewritten while transfer outstanding")
    engine("protected-drained", False, "outstanding transfer drained after revocation")
    page("protected-drained", 0, NEW_OWNER, "revoked page survived the outstanding transfer")
    page("protected-drained", 2, ZEROS, "sentinel intact after outstanding transfer")

    # Negative control: the same crash without revocation corrupts the reused page.
    engine("control-dead", True, "control transfer outstanding after driver death")
    engine("control-reused", True, "control page reused while transfer outstanding")
    page("control-reused", 0, NEW_OWNER, "control page holds new owner data")
    engine("control-drained", False, "control transfer drained")
    page("control-drained", 0, CORRUPTED, "negative control: reused page was corrupted")

    # Hazard, observed rather than required: once the client object is gone the
    # function is either untranslated or the unit has translation switched off.
    closed = checkpoints["closed"]["context"]
    check("destroying the object leaves the device uncontained",
          closed.get("translation_enabled") is False
          or closed.get("translation_type") == PASS_THROUGH,
          f"closed context={json.dumps(closed, sort_keys=True)}")
    return {
        "label": "[NATIVE-HW-EMULATED]",
        "passed": all(item["passed"] for item in results),
        "pages": {"target": target, "guard": guard, "sentinel": sentinel},
        "checks": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    try:
        verdict = judge(args.run_dir)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"passed": False, "error": str(error)}, sort_keys=True))
        return 1
    print(json.dumps(verdict, indent=1, sort_keys=True))
    return 0 if verdict["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
