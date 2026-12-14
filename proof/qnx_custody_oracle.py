"""Judge the custody runs: fw-qnx-guardian holds the IOMMU object and the DMA pool.

custody-crash-outstanding  the crash-with-DMA-in-flight plan, every grant and
                           revoke made by the guardian at the supervisor's request.
                           Every memory check of the fault-matrix judge applies.
custody-supervisor-death   the supervisor kills itself with a transfer pending.
                           Bus mastering is deliberately left on, so the host's
                           reads show what the IOMMU alone does: the function stays
                           translated, every pool page is unmapped, and the late
                           write is refused.

Everything decisive is read from the paused machine (context entry, page table,
command register, pages) or from the emulator's VT-d trace. Guest lines are used
to find events and as cross-checks.
"""

import re

from proof import qnx_matrix_oracle as matrix
from proof.qnx_matrix_oracle import (CANARY, CANARY_PAGE, PASS_THROUGH, POOL_PAGES, SENTINEL,
                                     VICTIM, ZERO_PAGE, Run, Verdict)

EDU_IDENTITY = (0x1234, 0x11E8)


def translated(record):
    context = record.get("context", {})
    return bool(context.get("present")) and context.get("translation_type") != PASS_THROUGH


def same_pool(run, verdict):
    """The supervisor's pool is the one the guardian allocated and holds."""
    held = run.find(r"FW_GUARD custody pool=0x([0-9a-f]+) pages=(\d+) sentinel=read-only canary=unmapped")
    used = run.find(r"FW custody guardian=\d+ pool=0x([0-9a-f]+) pages=(\d+)")
    verdict.check("guardian-holds-the-pool-the-supervisor-uses",
                  len(held) == 1 and held == used and int(held[0][0], 16) == run.base
                  and held[0][1] == str(POOL_PAGES), {"guardian": held, "supervisor": used})


def judge_crash(run, scenario, verdict, measurements):
    same_pool(run, verdict)
    records = [run.checkpoints[name] for name in run.order]
    verdict.check("translation-on-at-every-checkpoint", records and all(translated(r) for r in records))
    verdict.check("guardian-fenced-the-pool-after-the-supervisor-ended",
                  bool(run.find(r"FW_GUARD custody_held pid=\d+ status=0 revoked=1 cleared=1 .*")))


def judge_death(run, verdict, measurements):
    same_pool(run, verdict)
    verdict.check("supervisor-was-killed-after-submitting",
                  run.has("FW supervisor terminating with a transfer outstanding") and
                  run.has("FW_TEST supervisor_exit=137"))
    verdict.check("guardian-revoked-and-left-bus-mastering-on-by-design",
                  bool(run.find(r"FW_GUARD custody_held pid=\d+ status=137 revoked=1 cleared=skipped-test .*")))
    dead, after = run.checkpoints.get("supervisor-dead"), run.checkpoints.get("supervisor-after")
    dying = run.checkpoints.get("done-g1")
    if not verdict.check("state-observed-after-death", dead and after and dying):
        return
    seen = [r.get("pci") or {} for r in (dying, dead, after)]
    verdict.check("device-identity-confirmed-from-host",
                  all((p.get("vendor"), p.get("device")) == EDU_IDENTITY for p in seen))
    verdict.check("translation-on-after-the-death", translated(dead) and translated(after),
                  [dead["context"], after["context"]])
    verdict.check("bus-mastering-still-on-after-the-death",
                  all(p.get("bus_master") is True for p in seen[1:]), seen[1:])
    verdict.check("every-pool-page-unmapped-after-the-death",
                  after["access"][:POOL_PAGES] == ["-"] * POOL_PAGES, after["access"])
    verdict.check("sentinel-unchanged", after["data"][SENTINEL] == ZERO_PAGE)
    verdict.check("canary-unchanged", after["data"][CANARY] == CANARY_PAGE)
    verdict.check("transfer-resolved-before-final-inspection", after.get("engine_running") is False)
    changed = after["data"][VICTIM] != dying["data"][VICTIM]
    verdict.check("late-write-did-not-reach-its-page", not changed)
    refused = run.fault_count(VICTIM, True)
    verdict.check("vt-d-refused-the-late-write", refused >= 1, refused)
    timing = run.find(r"FW_GUARD custody_held .* after_us=(\d+)")
    measurements.update({
        "context_just_after_death": dead["context"],
        "context_one_second_later": after["context"],
        "pool_access_one_second_later": after["access"],
        "engine_running_just_after_death": dead.get("engine_running"),
        "refused_writes_at_the_pending_page": refused,
        # Reported by the guardian itself; descriptive only, never judged.
        "guardian_reported_after_us": int(timing[0][0]) if len(timing) == 1 else None,
    })


def judge(scenario, run_dir):
    expect = scenario["expect"]
    if expect == "protected":
        verdict = matrix.judge(scenario, run_dir)
        extra = Verdict()
        try:
            judge_crash(Run(run_dir), scenario, extra, verdict["measurements"])
        except (OSError, ValueError, KeyError, IndexError) as error:
            extra.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
        verdict["checks"].extend(extra.checks)
        verdict["passed"] = all(check["passed"] for check in verdict["checks"])
        return verdict
    verdict, measurements = Verdict(), {}
    try:
        if expect != "custody-death":
            raise ValueError(f"unknown expectation {expect}")
        judge_death(Run(run_dir), verdict, measurements)
    except (OSError, ValueError, KeyError, IndexError) as error:
        verdict.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
    return {"scenario": scenario["id"], "passed": verdict.passed, "checks": verdict.checks,
            "measurements": measurements, "trials": []}
