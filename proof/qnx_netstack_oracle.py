"""Judge one stock network stack run from host-side evidence.

QNX's io-sock with devs-em owns the e1000 and uses SMMUMAN (qnx.smmu=1). The host
sends numbered frames and looks twice: "ready", with the stack running, and
"killed", two seconds after the stack was killed. "marker" is the number of frames
sent when the guest announced the kill, before it happened, so every frame numbered
above it may have arrived after the death. Everything judged here was read by the
host (configuration space, the card's registers, its receive ring, the VT-d context
entry, frames found in guest memory) or recorded by the runner; the guest's own
lines are used only to confirm what ran.

Both modes: the stack ran behind a translated context entry, and every frame the
host found before the kill sat inside a receive buffer the stack had posted (so the
ring holds physical addresses and the membership test means something). After the
kill: the IOMMU no longer restricted the card, its receiver was still enabled with
free descriptors, and at least three more frames were sent.

Unguarded: bus mastering still on and a frame numbered above the marker inside a
posted buffer. Guarded: bus mastering clear and no frame numbered above the marker
anywhere in guest memory.
"""

import json
import re
from pathlib import Path

from proof.qnx_matrix_oracle import Verdict
from proof.qnx_wire import frame

CARD = (0x8086, 0x100E)
MIN_FRAMES_AFTER = 3
MIN_FRAMES_BEFORE = 3
RCTL_ENABLE = 1 << 1
STACK_LINES = ('FW_NET slog qnx.smmu="1"', "FW_NET slog Connected to smmuman",
               "FW_NET slog em0: added to devs-em.so")


def buffer_bytes(rctl):
    """Receive buffer size from RCTL.BSIZE and RCTL.BSEX (82540EM manual, RCTL)."""
    size, extended = (rctl >> 16) & 3, (rctl >> 25) & 1
    if extended:
        return {0: None, 1: 16384, 2: 8192, 3: 4096}[size]
    return {0: 2048, 1: 1024, 2: 512, 3: 256}[size]


def translated(context):
    return bool(context) and context.get("translation_enabled") is True and \
        context.get("present") is True and context.get("translation_type") == 0


class Run:
    def __init__(self, run_dir):
        self.root = Path(run_dir).resolve()
        self.lines = self._read("serial-text.log").splitlines()
        self.looks = {}
        for line in self._read("checkpoints.jsonl").splitlines():
            record = json.loads(line)
            if record["name"] in self.looks:
                raise ValueError(f"duplicate look {record['name']}")
            self.looks[record["name"]] = record
        mode = self.root / "mode"
        self.mode = mode.read_text(encoding="ascii").strip() if mode.exists() else ""

    def _read(self, name):
        path = self.root / name
        return path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""

    def find(self, pattern):
        compiled = re.compile(pattern)
        return [match.groups() for match in map(compiled.fullmatch, self.lines) if match]


def inside(address, buffers, size):
    return any(start <= address and address + 60 <= start + size for start in buffers)


def judge(run_dir, claimed=None):
    """Judge a run; claimed judges it as the other mode (sensitivity), never written."""
    run = Run(run_dir)
    if claimed is not None:
        run.mode = claimed
    verdict = Verdict()
    measurements = {"mode": run.mode}
    if not verdict.check("mode-known", run.mode in ("guarded", "unguarded"), run.mode):
        return finish(run, verdict, measurements)
    ready, marker, killed = (run.looks.get(name) for name in ("ready", "marker", "killed"))
    if not verdict.check("looks-recorded", ready and marker and killed, sorted(run.looks)):
        return finish(run, verdict, measurements)
    verdict.check("stock-stack-started-with-smmuman",
                  all(line in run.lines for line in STACK_LINES),
                  [line for line in STACK_LINES if line not in run.lines])
    verdict.check("stack-gone-before-the-second-look",
                  "FW_NET stack_processes=0" in run.lines)
    verdict.check("card-identity-confirmed-from-host",
                  all((look["pci"]["vendor"], look["pci"]["device"]) == CARD
                      for look in (ready, killed)),
                  [look["pci"] for look in (ready, killed)])

    # Every frame in memory is one the host sent, byte for byte, by then.
    forged = [item["number"] for look in (ready, killed) for item in look["frames"]
              if item["number"] > look["frames_sent"] or item["number"] < 1
              or bytes.fromhex(item["bytes"]) != frame(item["number"])]
    verdict.check("frames-are-the-hosts", not forged, forged[:10])

    size = buffer_bytes(ready["registers"]["RCTL"])
    posted = {address for address in ready["buffers"] if address}
    before = [item for item in ready["frames"] if item["number"] <= marker["frames_sent"]]
    outside = [item["number"] for item in before if not inside(item["address"], posted, size)]
    verdict.check("stack-received-through-the-iommu",
                  ready["pci"]["bus_master"] and ready["registers"]["RCTL"] & RCTL_ENABLE
                  and translated(ready["context"]),
                  {"pci": ready["pci"], "context": ready["context"]})
    verdict.check("ring-holds-the-received-frames",
                  size is not None and len({i["number"] for i in before}) >= MIN_FRAMES_BEFORE
                  and not outside,
                  {"frames": len(before), "outside": outside[:10], "buffer_bytes": size})
    verdict.check("no-later-frame-at-first-look",
                  all(item["number"] <= marker["frames_sent"] for item in ready["frames"]))

    sent_after = killed["frames_sent"] - marker["frames_sent"]
    late = [item for item in killed["frames"] if item["number"] > marker["frames_sent"]]
    landed = sorted({item["number"] for item in late if inside(item["address"], posted, size)})
    anywhere = sorted({item["number"] for item in late})
    verdict.check("frames-kept-arriving-after-the-kill", sent_after >= MIN_FRAMES_AFTER,
                  sent_after)
    verdict.check("receiver-still-enabled-with-free-descriptors",
                  killed["registers"]["RCTL"] & RCTL_ENABLE
                  and killed["registers"]["RDH"] != killed["registers"]["RDT"]
                  and killed["ring"] == ready["ring"],
                  killed["registers"])
    verdict.check("iommu-no-longer-restricts-the-card", not translated(killed["context"]),
                  killed["context"])
    if run.mode == "guarded":
        verdict.check("guardian-followed-the-stack",
                      bool(run.find(r"FW_GUARD watching pid=\d+ device=8086:100e:0 .*"))
                      and bool(run.find(r"FW_GUARD owner_detached pid=\d+ status=0 following")))
        verdict.check("bus-master-cleared-after-death", not killed["pci"]["bus_master"],
                      killed["pci"])
        verdict.check("no-later-frame-anywhere-in-memory", not anywhere, anywhere)
    else:
        verdict.check("bus-master-still-on-after-death", killed["pci"]["bus_master"],
                      killed["pci"])
        verdict.check("later-frames-landed-in-the-dead-stacks-buffers", bool(landed), anywhere)
    timing = run.find(r"FW_GUARD cleared attempts=(\d+) attach_us=(\d+) write_us=(\d+) .*")
    wait = run.find(r"FW_NET attach_wait_s=(\d+)")
    measurements.update({
        "marker_frame": marker["frames_sent"],
        "frames_sent_after_marker": sent_after,
        "later_frames_in_posted_buffers": landed,
        "later_frames_anywhere": anywhere,
        "frames_in_buffers_before_kill": len({i["number"] for i in before}),
        "posted_buffers": len(posted),
        "buffer_bytes": size,
        "context_ready": ready["context"],
        "context_killed": killed["context"],
        "bus_master_killed": killed["pci"]["bus_master"],
        "rdh_ready": ready["registers"]["RDH"],
        "rdh_killed": killed["registers"]["RDH"],
        # Reported by the guest; descriptive only, never judged.
        "em0_attach_wait_s": int(wait[0][0]) if len(wait) == 1 else None,
        "guardian_reported_write_us": int(timing[0][2]) if len(timing) == 1 else None,
    })
    return finish(run, verdict, measurements)


def finish(run, verdict, measurements):
    return {"run": run.root.name, "mode": run.mode, "passed": verdict.passed,
            "checks": verdict.checks, "measurements": measurements}
