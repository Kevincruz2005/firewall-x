"""Judge the native leased-pages runs.

In leased mode the supervisor hands a driver a single-use handle for each leased
page, the driver maps it and writes there directly, and every retirement takes
the driver's CPU mappings back (shm_revoke) before the IOMMU revoke.

leased-crash-outstanding  the crash-outstanding plan in leased mode: every check
                          of the fault-matrix judge, plus proof that the mapping
                          was used and the CPU revoke ran at every retirement.
leased-stuck-revoked      a driver that keeps writing its page and stops talking
                          to the supervisor. Page contents and device page tables
                          come from the paused emulator; the guest's lines give
                          the lifecycle and are cross-checks only.
"""

import re

from proof import qnx_matrix_oracle as matrix
from proof.qnx_matrix_oracle import (CANARY, CANARY_PAGE, PASS_THROUGH, POOL_PAGES, SENTINEL,
                                     VICTIM, ZERO_PAGE, Run, Verdict, first_failures, page)

OWNED = ["rw", "rw", "rw", "r", "-"]
CLOSED = ["-", "-", "-", "r", "-"]
ESRCH = 3  # QNX errno for a process that no longer exists
COUNTER = slice(64, 72)  # where the stuck driver writes, after its 64-byte marker


def copies(run):
    return {int(g): (int(w), int(r), int(m)) for g, w, r, m in
            run.find(r"FW copies generation=(\d+) writes=(\d+) reads=(\d+) maps=(\d+)")}


def leased_checks(run, verdict, generations):
    used = copies(run)
    wrong = [(g, used.get(g)) for g in generations
             if used.get(g) is None or used[g][0] or used[g][1] or used[g][2] < POOL_PAGES]
    verdict.check("leased-mapping-used", not wrong, first_failures(wrong))
    # Each retirement line must be preceded, since the previous one, by this
    # generation's CPU revoke with rc 0 or ESRCH.
    pattern = re.compile(r"FW cpu_revoked generation=(\d+) pid=\d+ rc=(\d+) handles_deleted=\d+ "
                         r"when=retirement")
    seen, missing = {}, []
    for line in run.lines:
        found = pattern.fullmatch(line)
        if found:
            seen[int(found.group(1))] = int(found.group(2))
        retired = re.fullmatch(r"FW retirement generation=(\d+) .*", line)
        if retired:
            g = int(retired.group(1))
            if seen.pop(g, None) not in (0, ESRCH):
                missing.append(g)
    verdict.check("cpu-revoked-at-every-retirement", not missing and not seen,
                  first_failures(missing or sorted(seen)))
    offset = run.find(r"FW_DRV leased generation=1 map=ok mem_offset=([a-z]+\d+)")
    return {"mapping_used": {str(g): {"copies_written": used[g][0], "copies_read": used[g][1],
                                      "handles": used[g][2]} for g in generations if g in used},
            "driver_mem_offset": offset[0][0] if offset else None}


def judge_crash(scenario, run_dir):
    verdict = matrix.judge(scenario, run_dir)
    extra = Verdict()
    try:
        run = Run(run_dir)
        measured = leased_checks(run, extra, list(range(1, scenario["cycles"] + 2)))
        verdict["measurements"].update(measured)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        extra.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
    verdict["checks"] += extra.checks
    verdict["passed"] = verdict["passed"] and extra.passed
    return verdict


def counter(data):
    return int.from_bytes(data[VICTIM][COUNTER], "little")


def judge_stuck(scenario, run_dir):
    verdict = Verdict()
    measurements = {}
    try:
        run = Run(run_dir)
        records = [run.checkpoints[name] for name in run.order]
        verdict.check("translation-on-at-every-checkpoint",
                      records and all(r["context"].get("present") and
                                      r["context"].get("translation_type") != PASS_THROUGH
                                      for r in records))
        verdict.check("sentinel-never-written",
                      all(r["data"][SENTINEL] == ZERO_PAGE for r in records))
        verdict.check("canary-never-written", all(r["data"][CANARY] == CANARY_PAGE for r in records))
        spawned = run.find(r"FW spawn generation=(\d+) pid=(\d+)")
        verdict.check("every-generation-ran", [int(g) for g, _ in spawned] == [1, 2], spawned)
        pid = spawned[0][1] if spawned else None

        # Generation 1: marked through its mapping, then writing, then silent.
        expected = [page(1, slot) for slot in range(POOL_PAGES)]
        marked = run.checkpoints.get("marked-g1")
        verdict.check("stuck-generation-marked-through-the-mapping",
                      run.has("FW_DRV stuck generation=1") and marked is not None and
                      marked["data"][:POOL_PAGES] == expected)
        a, b = run.checkpoints.get("writing-a-g1"), run.checkpoints.get("writing-b-g1")
        writing = a is not None and b is not None and a["data"][VICTIM] != b["data"][VICTIM]
        verdict.check("driver-was-writing-before-the-revoke", writing,
                      (counter(a["data"]), counter(b["data"])) if a and b else "missing")

        # The deadline, the CPU revoke of the live driver, and the host's two looks.
        deadline = run.find(r"FW deadline generation=1 silent_ms=(\d+)")
        verdict.check("deadline-fired-after-the-configured-silence",
                      len(deadline) == 1 and int(deadline[0][0]) >= 1000, deadline)
        revoked = run.find(r"FW cpu_revoked generation=1 pid=(\d+) rc=(\d+) handles_deleted=\d+ "
                           r"when=deadline")
        verdict.check("live-driver-cpu-revoked", revoked == [(pid, "0")], revoked)
        verdict.check("host-looked-before-anything-else-changed",
                      run.has("FW revoke_gate generation=1 released=1"))
        ra, rb = run.checkpoints.get("revoked-a"), run.checkpoints.get("revoked-b")
        verdict.check("pages-unchanged-after-the-revoke",
                      ra is not None and rb is not None and ra["data"] == rb["data"])
        order = run.order
        verdict.check("looks-taken-before-generation-2",
                      "revoked-b" in order and "admitted-g2" in order and
                      order.index("revoked-b") < order.index("admitted-g2"))
        verdict.check("driver-faulted-on-its-next-write",
                      run.find(r"FW exit generation=1 pid=(\d+) kind=unexpected signal=(\d+) "
                               r"notice=(?:pulse|timeout)") == [(pid, "11")] and
                      not run.find(r"FW deadline_unfaulted .*"))
        verdict.check("retirement-revoked-and-probed",
                      len(run.find(r"FW retirement generation=1 policy=firewall outstanding=[01] "
                                   r"held=3 revoked=3 probes_refused=3 reason=none")) == 1)

        # Generation 2 gets closed pages, marks them, finds them intact and finishes.
        second = [page(2, slot) for slot in range(POOL_PAGES)]
        admitted, marked2, check = (run.checkpoints.get(f"{stage}-g2")
                                    for stage in ("admitted", "marked", "verify"))
        verdict.check("device-page-tables-match-ownership",
                      admitted is not None and marked2 is not None and
                      admitted["access"] == CLOSED and marked2["access"] == OWNED)
        verdict.check("reused-pages-intact",
                      marked2 is not None and check is not None and
                      marked2["data"][:POOL_PAGES] == second and check["data"][:POOL_PAGES] == second)
        verdict.check("final-generation-finished",
                      run.has("FW_DRV roundtrip generation=2 matched=1") and
                      run.has("FW_DRV final generation=2") and run.has("FW_BACKING released") and
                      run.has("FW_TEST supervisor_exit=0"))
        verdict.check("no-hold", not run.find(r"FW failed_safe .*"))
        attested = len(run.find(r"FW attestation unmapped_read=refused unmapped_write=refused"))
        verdict.check("attested-before-every-generation", attested == 2, f"{attested}/2")
        measurements = leased_checks(run, verdict, [1, 2])
        measurements.update({
            "silent_ms": int(deadline[0][0]) if deadline else None,
            "counter_at_writing_a": counter(a["data"]) if a else None,
            "counter_at_writing_b": counter(b["data"]) if b else None,
            "counter_after_revoke": counter(ra["data"]) if ra else None,
        })
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        verdict.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
    return {"scenario": scenario["id"], "passed": verdict.passed, "checks": verdict.checks,
            "measurements": measurements, "trials": []}


def judge(scenario, run_dir):
    if scenario["kind"] == "leased":
        return judge_crash(scenario, run_dir)
    return judge_stuck(scenario, run_dir)
