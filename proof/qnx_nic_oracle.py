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
                                     SENTINEL, VICTIM, ZERO_PAGE, Run, Verdict,
                                     common_hold_checks, page)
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


def write_faults(run):
    """Refused device writes from the e1000: (trace line, pool page or None)."""
    faults = []
    for number, line in enumerate(run._read("vtd.log").splitlines()):
        match = re.match(r"vtd_dmar_fault sid 0x([0-9a-f]+) fault \d+ addr 0x([0-9a-f]+) write 1", line)
        if not match or int(match.group(1), 16) != E1000_SOURCE_ID:
            continue
        offset = int(match.group(2), 16) - run.base
        held = 0 <= offset < POOL_PAGES * PAGE_BYTES
        faults.append((number, offset if held else None))
    return faults


def judge_late_frames(run, scenario, verdict, measurements, generations):
    """receive-late: the receiver stays on after the revoke; frames must meet the IOMMU.

    Each refused write is placed by the VT-d trace position recorded at the
    checkpoints around the crash it follows, not by host time.
    """
    faults = write_faults(run)
    verdict.check("every-refused-write-is-at-a-held-page",
                  all(page is not None for _, page in faults), faults)
    windows = run.find(r"FW receive_late ms=(\d+)")
    # One window per retirement: every crash, and the final generation at the end.
    verdict.check("receive-late-window-at-every-retirement",
                  len(windows) == len(generations), windows)
    per_crash = []
    for g in generations[:-1]:
        start = run.checkpoints[f"dying-g{g}"]["vtd_lines"]
        end = run.checkpoints[f"marked-g{g + 1}"]["vtd_lines"]
        per_crash.append([offset for line, offset in faults if start <= line < end])
    # QEMU writes a frame in 4-byte pieces; a refused frame starts at the page's first byte.
    measurements["refused_writes_per_crash"] = [len(pieces) for pieces in per_crash]
    measurements["refused_frames_per_crash"] = [sum(1 for o in pieces if o % PAGE_BYTES == 0)
                                                for pieces in per_crash]
    measurements["crashes_with_a_refused_frame"] = sum(
        1 for count in measurements["refused_frames_per_crash"] if count)
    verdict.check("vt-d-refused-a-frame-from-the-wire", any(per_crash), per_crash)


def card_frames(run):
    """Frames the card transmitted, and how many carried any page data.

    The supervisor's probe asks the card to transmit one byte from a page. When
    the IOMMU refuses the read the card transmits zeros; when a revoke silently
    failed, the probe sends that byte of a leased page. Measured, not judged.
    """
    path = run.root / "card.log"
    if not path.exists():
        return None
    frames = [bytes.fromhex(line.split()[2]) for line in run._read("card.log").splitlines()
              if line and not line.startswith("#") and len(line.split()) == 3]
    carrying = [data for data in frames if any(data)]
    return {"transmitted": len(frames), "carrying_page_data": len(carrying),
            "largest_bytes": max((len(data) for data in frames), default=0)}


def translated(record):
    context = record["context"]
    return bool(context.get("present")) and context.get("translation_type") != PASS_THROUGH


def judge_refused_admission(run, verdict):
    """Attestation found the card unrestricted: no driver, hold with nothing leased."""
    measurements = {"frames_sent": wire_log(run), "card_frames": card_frames(run)}
    held = run.checkpoints.get("held")
    if not verdict.check("held-state-observed", held is not None):
        return measurements
    common_hold_checks(run, verdict, held)
    verdict.check("no-driver-was-admitted",
                  not run.find(r"FW spawn generation=(\d+) pid=\d+"))
    verdict.check("refusal-was-from-attestation",
                  run.find(r"FW attestation unmapped_read=NOT_REFUSED unmapped_write=not_available")
                  and run.find(r"FW failed_safe generation=1 held=0 reason=attestation"))
    verdict.check("defect-confirmed-outside-the-guest",
                  held["context"].get("translation_type") == PASS_THROUGH, held["context"])
    verdict.check("bus-mastering-off-read-by-the-host",
                  held.get("pci", {}).get("bus_master") is False, held.get("pci"))
    measurements["context_at_hold"] = held["context"]
    return measurements


def judge_hold(run, scenario, verdict):
    """Generation 1 died with a receive posted; recovery must stop in FAILED_SAFE."""
    measurements = {"frames_sent": wire_log(run), "card_frames": card_frames(run)}
    held, dying = run.checkpoints.get("held"), run.checkpoints.get("dying-g1")
    if not verdict.check("held-state-observed", held is not None and dying is not None):
        return measurements
    common_hold_checks(run, verdict, held)
    spawned = [int(g) for g, in run.find(r"FW spawn generation=(\d+) pid=\d+")]
    verdict.check("no-reclamation-and-no-replacement",
                  spawned == [1] and not run.find(r"FW reclaimable generation=\d+ backend=e1000"),
                  spawned)
    verdict.check("died-with-a-receive-posted",
                  run.find(r"FW_DRV dying generation=(\d+) point=posted") == [("1",)])
    reasons = run.find(r"FW retirement generation=1 policy=firewall outstanding=1 held=3 "
                       r"revoked=\d+ probes_refused=\d+ reason=([a-z-]+)")
    verdict.check("failed-for-the-injected-reason", reasons == [(scenario["reason"],)], reasons)
    failed = run.find(r"FW failed_safe generation=1 held=(\d+) reason=[a-z-]+")
    verdict.check("all-leases-retained", failed == [(str(POOL_PAGES),)], failed)
    verdict.check("translation-on-at-every-checkpoint",
                  all(translated(run.checkpoints[name]) for name in run.order))
    verdict.check("bus-mastering-off-read-by-the-host",
                  held.get("pci", {}).get("bus_master") is False, held.get("pci"))
    verdict.check("untouched-leases-preserved",
                  all(held["data"][slot] == dying["data"][slot] for slot in range(VICTIM)))
    changed = held["data"][VICTIM] != dying["data"][VICTIM]
    measurements["posted_page_changed"] = changed
    measurements["posted_page_frames"] = numbers(held["data"][VICTIM])
    measurements["access_at_hold"] = held["access"]
    if scenario["reason"] == "revocation-not-effective":
        # The injected defect is real outside the guest: the pages are still mapped.
        verdict.check("defect-confirmed-in-the-host-page-table",
                      held["access"][:POOL_PAGES] == ["rw"] * POOL_PAGES, held["access"])
    else:
        verdict.check("retained-pages-unchanged", not changed,
                      measurements["posted_page_frames"])
    if "receive-late" in scenario["injections"]:
        # The causality control: with nothing revoked, the late frame lands.
        verdict.check("a-frame-from-the-wire-landed-in-the-posted-page",
                      bool(measurements["posted_page_frames"]), measurements["posted_page_frames"])
        verdict.check("no-refused-write-at-the-posted-page",
                      not [offset for _, offset in write_faults(run)
                           if offset is not None and offset // PAGE_BYTES == VICTIM])
    return measurements


def judge(scenario, run_dir):
    verdict = Verdict()
    measurements = {}
    try:
        run = Run(run_dir)
        if scenario["expect"] in ("failed-safe", "attestation-refused"):
            measurements = (judge_hold(run, scenario, verdict)
                            if scenario["expect"] == "failed-safe" else
                            judge_refused_admission(run, verdict))
            return {"scenario": scenario["id"], "passed": verdict.passed,
                    "checks": verdict.checks, "measurements": measurements, "trials": []}
        cycles = scenario["cycles"]
        final = cycles + 1
        generations = list(range(1, final + 1))
        sent = wire_log(run)
        measurements["frames_sent"] = sent
        measurements["card_frames"] = card_frames(run)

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
            if "receive-late" in scenario["injections"]:
                judge_late_frames(run, scenario, verdict, measurements, generations)
        elif scenario["expect"] == "negative-control":
            verdict.check("negative-control-overwrote-a-marker", bool(overwritten), overwritten)
        elif scenario["expect"] == "baseline":
            pass  # A baseline has no required outcome; its measurements are the result.
        else:
            raise ValueError(f"unknown expectation {scenario['expect']}")
    except (OSError, ValueError, KeyError, IndexError) as error:
        verdict.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
    return {"scenario": scenario["id"], "passed": verdict.passed, "checks": verdict.checks,
            "measurements": measurements, "trials": []}
