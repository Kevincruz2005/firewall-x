"""Judge one native e1000 receive-custody run.

Evidence, by source:
  host   page contents and device permissions from the paused emulator
         (checkpoints.jsonl, pages/); refused device accesses from the emulator's
         VT-d trace (vtd.log); every frame the host sent, numbered (wire.log).
  guest  process lifecycle and the supervisor's own retirement lines, used only
         as cross-checks and to count generations.

The question: after a driver generation died with a receive posted, did a frame
from the wire land in a page that a later generation had been given and had
marked? The marker rule is the EDU driver's, rebuilt here from
proof.qnx_matrix_oracle, so no guest output decides integrity.
"""

import re

from proof.qnx_matrix_oracle import (CANARY, CANARY_PAGE, PAGE_BYTES, PASS_THROUGH, POOL_PAGES,
                                     SENTINEL, ZERO_PAGE, Run, Verdict, page)
from proof.qnx_wire import numbers

E1000_SOURCE_ID = 0x10


def wire_log(run):
    sent = []
    for line in run._read("wire.log").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        number, _ = line.split()
        sent.append(int(number))
    if sent != list(range(1, len(sent) + 1)):
        raise ValueError("wire.log is not a gapless sequence")
    return len(sent)


def read_faults(run):
    """Refused device reads that began at the first byte of each pool page."""
    counts = [0] * POOL_PAGES
    for match in re.finditer(
            r"vtd_dmar_fault sid 0x([0-9a-f]+) fault \d+ addr 0x([0-9a-f]+) write ([01])",
            run._read("vtd.log")):
        source, address, write = int(match.group(1), 16), int(match.group(2), 16), match.group(3)
        offset = address - run.base
        if (source == E1000_SOURCE_ID and write == "0" and offset >= 0 and
                offset % PAGE_BYTES == 0 and offset // PAGE_BYTES < POOL_PAGES):
            counts[offset // PAGE_BYTES] += 1
    return counts


def translated(record):
    context = record["context"]
    return bool(context.get("present")) and context.get("translation_type") != PASS_THROUGH


def judge(scenario, run_dir):
    verdict = Verdict()
    measurements = {}
    try:
        run = Run(run_dir)
        cycles = scenario["cycles"]
        final = cycles + 1
        generations = list(range(1, final + 1))
        sent = wire_log(run)
        measurements["frames_sent"] = sent

        spawned = [int(g) for g, in run.find(r"FW spawn generation=(\d+) pid=\d+")]
        verdict.check("every-generation-ran", spawned == generations, spawned)
        deaths = [int(g) for g, in run.find(r"FW_DRV dying generation=(\d+) point=posted")]
        verdict.check("every-earlier-generation-died-with-a-receive-posted",
                      deaths == generations[:-1], deaths)
        verdict.check("scenario-completed",
                      run.has("FW_TEST supervisor_exit=0") and run.has("FW_TEST scenario_end"))

        records = [run.checkpoints[name] for name in run.order]
        verdict.check("translation-on-at-every-checkpoint",
                      records and all(translated(record) for record in records))
        verdict.check("sentinel-never-written",
                      all(record["data"][SENTINEL] == ZERO_PAGE for record in records))
        verdict.check("canary-never-written",
                      all(record["data"][CANARY] == CANARY_PAGE for record in records))

        # Generation 1 has no predecessor; every later one is a trial.
        overwritten, seen_frames = {}, set()
        for g in generations:
            marked, verify = run.checkpoints.get(f"marked-g{g}"), run.checkpoints.get(f"verify-g{g}")
            if not verdict.check(f"generation-{g}-observed", marked and verify):
                continue
            verdict.check(f"generation-{g}-marked-every-page",
                          all(marked["data"][slot] == page(g, slot) for slot in range(POOL_PAGES)))
            changed = [slot for slot in range(POOL_PAGES)
                       if verify["data"][slot] != marked["data"][slot]]
            frames = [n for slot in changed for n in numbers(verify["data"][slot])]
            seen_frames.update(frames)
            if g > 1 and changed:
                overwritten[g] = {"pages": changed, "frames": frames}
            if g == 1:
                verdict.check("control-generation-1-unchanged", not changed, changed)
        trials = len(generations) - 1
        measurements["trials"] = trials
        measurements["markers_overwritten"] = len(overwritten)
        measurements["overwrites"] = overwritten
        verdict.check("every-overwrite-is-a-frame-from-the-wire",
                      all(entry["frames"] and len(entry["frames"]) == len(entry["pages"])
                          for entry in overwritten.values()), overwritten)

        received = run.checkpoints.get(f"received-g{final}")
        if verdict.check("final-generation-received", received is not None):
            got = numbers(received["data"][1])
            measurements["final_frame"] = got[0] if got else None
            # Proves the wire was live and the device still receives after the crashes.
            verdict.check("final-receive-holds-a-frame-sent-by-the-host",
                          len(got) == 1 and 1 <= got[0] <= sent, got)
            verdict.check("final-frame-is-newer-than-any-earlier-one",
                          len(got) == 1 and all(got[0] > n for n in seen_frames),
                          {"final": got, "earlier": sorted(seen_frames)})

        retirements = run.find(r"FW retirement generation=(\d+) policy=([a-z]+) outstanding=([01]) "
                               r"held=(\d+) revoked=(\d+) probes_refused=(\d+) reason=([a-z-]+)")
        verdict.check("every-generation-retired",
                      [int(r[0]) for r in retirements] == generations, retirements)

        if scenario["expect"] == "protected":
            verdict.check("no-marker-overwritten", not overwritten, overwritten)
            verdict.check("every-retirement-revoked-and-probed-every-held-page",
                          all(r[4] == r[3] == r[5] == str(POOL_PAGES) and r[6] == "none"
                              for r in retirements), retirements)
            faults = read_faults(run)
            measurements["refused_reads_at_page_start"] = faults
            # The host trace, not the guest line: each retirement's probe of each
            # held page was refused, and page 0 is also probed at every admission.
            verdict.check("host-trace-shows-every-probe-refused",
                          faults[0] >= 2 * len(generations) and
                          all(count >= len(generations) for count in faults[1:]), faults)
        elif scenario["expect"] == "negative-control":
            verdict.check("negative-control-overwrote-a-marker", bool(overwritten), overwritten)
        else:
            raise ValueError(f"unknown expectation {scenario['expect']}")
    except (OSError, ValueError, KeyError, IndexError) as error:
        verdict.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
    return {"scenario": scenario["id"], "passed": verdict.passed, "checks": verdict.checks,
            "measurements": measurements, "trials": []}
