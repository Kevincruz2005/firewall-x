"""Judge one drop-in guardian run from host-side evidence.

The unmodified Apache NuttX EDU driver owns its device and its own SMMUMAN domain.
Its adaptation layer fills the destination of the driver's device-to-memory
transfer with 0xd1, takes the host checkpoint "dying" and kills the driver. The
guest then takes "owner-dead" and, one second later, "owner-after" of the same
pages. Everything judged here is read by the host (configuration space, the EDU
engine status, page dumps) or recorded by the runner; the guardian's own log is
used only to confirm it was watching.

Guarded: the page must still be all marker bytes at "owner-after", bus mastering
must be clear, and the transfer must have been pending when the host first looked
after the death. Unguarded: the page must hold exactly the driver's data in its
first 2048 bytes and the marker after them, so the late write is attributable to
the dead driver's transfer and not to a reused page.
"""

import json
import re
from pathlib import Path

from proof.qnx_matrix_oracle import Verdict

VENDORED_SHA256 = "ec65402220ca479c9778c953765d4d666586e8823091b3f70023ba18d87b5c00"
EDU_IDENTITY = (0x1234, 0x11E8)
MARKER = 0xD1
PAGE = 4096
BLOCK = 2048


def driver_block():
    """The 2048 bytes the NuttX driver sends and reads back (pci_qemu_edu_test_dma)."""
    value = 0x0011223344 & 0xFFFFFFFF
    words = bytearray()
    for _ in range(BLOCK // 4):
        value ^= (value << 13) & 0xFFFFFFFF
        value ^= value >> 17
        value ^= (value << 5) & 0xFFFFFFFF
        words += value.to_bytes(4, "little")
    return bytes(words)


class Run:
    def __init__(self, run_dir):
        self.root = Path(run_dir).resolve()
        self.lines = self._read("serial-text.log").splitlines()
        self.checkpoints = {}
        for line in self._read("checkpoints.jsonl").splitlines():
            record = json.loads(line)
            if record["name"] in self.checkpoints:
                raise ValueError(f"duplicate checkpoint {record['name']}")
            record["data"] = [(self.root / page["file"]).read_bytes() for page in record["pages"]]
            self.checkpoints[record["name"]] = record
        provenance = self.root / "provenance.json"
        self.provenance = json.loads(provenance.read_text(encoding="ascii")) \
            if provenance.exists() else {}
        mode = self.root / "mode"
        self.mode = mode.read_text(encoding="ascii").strip() if mode.exists() else ""

    def _read(self, name):
        path = self.root / name
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    def find(self, pattern):
        compiled = re.compile(pattern)
        return [match.groups() for match in map(compiled.fullmatch, self.lines) if match]

    def has(self, line):
        return line in self.lines


def function(record):
    found = (record or {}).get("pci") or {}
    return found if (found.get("vendor"), found.get("device")) == EDU_IDENTITY else None


def judge(run_dir, claimed=None):
    """Judge a run; claimed judges it as the other mode (sensitivity), never written."""
    run = Run(run_dir)
    if claimed is not None:
        run.mode = claimed
    verdict = Verdict()
    measurements = {"mode": run.mode}
    if not verdict.check("mode-known", run.mode in ("guarded", "unguarded"), run.mode):
        return finish(run, verdict, measurements)
    verdict.check("vendored-driver-unmodified",
                  run.provenance.get("vendored_driver_sha256") == VENDORED_SHA256,
                  run.provenance.get("vendored_driver_sha256"))
    dying_line = run.find(r"FW_NX dying point=dma-to-memory slot=(\d) dest=0x([0-9a-f]+)")
    dying = run.checkpoints.get("dying")
    dead = run.checkpoints.get("owner-dead")
    after = run.checkpoints.get("owner-after")
    if not verdict.check("state-observed-at-and-after-death",
                         len(dying_line) == 1 and dying and dead and after,
                         sorted(run.checkpoints)):
        return finish(run, verdict, measurements)
    seen = [function(record) for record in (dying, dead, after)]
    verdict.check("device-identity-confirmed-from-host", all(seen),
                  [record.get("pci") for record in (dying, dead, after)])
    verdict.check("driver-killed-with-a-transfer-to-memory-pending",
                  run.has("FW_TEST owner_exit=137") and dying.get("engine_running") is True
                  and bool(seen[0] and seen[0]["bus_master"]),
                  {"engine": dying.get("engine_running"), "pci": dying.get("pci")})
    destination = dying["pages"][0]["address"]
    verdict.check("checkpoints-show-the-destination",
                  int(dying_line[0][1], 16) == destination and
                  all(record["pages"][0]["address"] == destination for record in (dead, after)))
    verdict.check("marker-in-place-at-death", dying["data"][0] == bytes([MARKER]) * PAGE)
    final = after["data"][0]
    landed = final == driver_block() + bytes([MARKER]) * (PAGE - BLOCK)
    untouched = final == bytes([MARKER]) * PAGE
    if run.mode == "guarded":
        verdict.check("guardian-watched-the-owner",
                      bool(run.find(r"FW_GUARD watching pid=\d+ device=1234:11e8:0 .*")))
        verdict.check("transfer-pending-when-first-observed-after-death",
                      dead.get("engine_running") is True)
        verdict.check("bus-master-cleared-after-death",
                      bool(seen[1] and seen[2]) and not seen[1]["bus_master"]
                      and not seen[2]["bus_master"])
        verdict.check("transfer-resolved-before-final-inspection",
                      after.get("engine_running") is False)
        verdict.check("destination-page-unchanged", untouched)
    else:
        verdict.check("driver-data-landed-after-death", landed)
    timing = run.find(r"FW_GUARD cleared attempts=(\d+) attach_us=(\d+) write_us=(\d+) .*")
    measurements.update({
        "destination": f"0x{destination:x}",
        "engine_running_at_death": dying.get("engine_running"),
        "engine_running_just_after_death": dead.get("engine_running"),
        "engine_running_one_second_later": after.get("engine_running"),
        "bus_master_just_after_death": bool(seen[1] and seen[1]["bus_master"]),
        "bus_master_one_second_later": bool(seen[2] and seen[2]["bus_master"]),
        "context_just_after_death": dead.get("context"),
        "page_after": "driver-data" if landed else "marker" if untouched else "other",
        # Reported by the guardian itself; descriptive only, never judged.
        "guardian_reported_write_us": int(timing[0][2]) if len(timing) == 1 else None,
    })
    return finish(run, verdict, measurements)


def finish(run, verdict, measurements):
    return {"run": run.root.name, "mode": run.mode, "passed": verdict.passed,
            "checks": verdict.checks, "measurements": measurements}
