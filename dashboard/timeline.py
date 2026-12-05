"""Turn one native run's page dumps into a memory-ownership timeline.

Every cell comes from a paused-machine snapshot. Nothing is interpolated or
animated.
"""

import hashlib
import re

from proof import qnx_matrix_oracle as oracle

ATTRIBUTION_WINDOW = 64
MAX_CHECKPOINTS = 16
MAX_EVENTS = 60
EVENT = re.compile(r"FW (attestation|spawn|exit|quarantined|retirement|reclaimable|restarting|"
                   r"failed_safe|contained|stray_write)\b.*")


def describe(data, owner):
    """Name a page's content as seen during one generation.

    The driver's byte pattern repeats modulo 256, so the nearest generation at or
    before the owner is the attribution; no collision lies within the window.
    """
    if data == oracle.ZERO_PAGE:
        return 0, "zero"
    if data == oracle.CANARY_PAGE:
        return 0, "canary intact"
    for generation in range(owner, max(0, owner - ATTRIBUTION_WINDOW), -1):
        for kind in range(oracle.POOL_PAGES):
            if data == oracle.page(generation, kind):
                return generation, f"g{generation} marker {kind}"
        if data == oracle.page(generation, oracle.PAYLOAD_KIND):
            return generation, f"g{generation} DMA payload"
    return 0, "unrecognised " + hashlib.sha256(data).hexdigest()[:8]


def timeline(run_dir):
    run = oracle.Run(run_dir)
    rows = []
    for name in run.order[:MAX_CHECKPOINTS]:
        record = run.checkpoints[name]
        suffix = re.search(r"-g(\d+)$", name)
        owner = int(suffix.group(1)) if suffix else 0
        pages = []
        for index, data in enumerate(record["data"]):
            written_by, description = describe(data, owner)
            pool = index < oracle.POOL_PAGES
            pages.append({
                "content": description,
                "access": record["access"][index],
                # Data of an earlier generation inside a buffer a later one has written.
                "stale": bool(pool and owner and written_by and written_by < owner
                              and name.startswith(("verify-", "done-", "dying-"))),
            })
        rows.append({"checkpoint": name, "transfer_pending": bool(record.get("engine_running")),
                     "pages": pages})
    events = [line for line in run.lines if EVENT.fullmatch(line)]
    return {"scenario": run.root.name, "rows": rows, "events": events[:MAX_EVENTS],
            "truncated": len(run.order) > MAX_CHECKPOINTS or len(events) > MAX_EVENTS}
