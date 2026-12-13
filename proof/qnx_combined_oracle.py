"""Judge the combined run: interrupts, the security policy and the guardian at once.

Each scenario keeps the unchanged interrupt judge (proof/qnx_irq_oracle.py, which
includes the matrix judge) and adds the policy checks of
proof/qnx_secpol_oracle.py and two guardian checks: the supervisor was started
under fw-qnx-guardian, and bus mastering was off, read back by the guardian, once
the supervisor had ended. After a normal exit the supervisor has already turned it
off; only the supervisor-termination scenario, judged by the matrix judge's
guarded checks from the host, shows the guardian stopping a pending transfer.
"""

from proof import qnx_irq_oracle as irq_oracle
from proof import qnx_secpol_oracle as secpol_oracle
from proof import qnx_matrix_oracle as matrix_oracle
from proof.qnx_matrix_oracle import Verdict


def judge(scenario, run_dir):
    if scenario["kind"] == "irq":
        verdict = irq_oracle.judge(scenario, run_dir)
    else:
        verdict = matrix_oracle.judge(scenario, run_dir)
    extra = Verdict()
    measurements = {}
    lines = secpol_oracle.lines_of(run_dir)
    secpol_oracle.policy_checks(lines, extra)
    secpol_oracle.type_checks(lines, extra, measurements)
    extra.check("supervisor-started-under-the-guardian",
                "FW_TEST guarded_supervisor=1" in lines and
                len(secpol_oracle.find(lines, r"FW_GUARD watching pid=\d+ device=1234:11e8:0 .*")) == 1)
    ended = secpol_oracle.find(lines, r"FW_GUARD owner_ended pid=\d+ status=(\d+) detached=(\d) cleared=(\d)")
    extra.check("bus-mastering-off-after-the-supervisor-ended",
                len(ended) == 1 and ended[0][2] == "1", ended)
    timing = secpol_oracle.find(lines, r"FW_GUARD cleared attempts=\d+ attach_us=\d+ write_us=(\d+) .*")
    # Reported by the guardian itself; descriptive only, never judged.
    measurements["guardian_reported_write_us"] = int(timing[0][0]) if len(timing) == 1 else None
    verdict["checks"] += extra.checks
    verdict["passed"] = bool(verdict["passed"]) and extra.passed
    verdict.setdefault("measurements", {}).update(measurements)
    return verdict
