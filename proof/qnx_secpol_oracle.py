"""Judge runs made under the FIREWALL X security policy (qnx/secpol/firewall.te).

Matrix scenarios keep the unchanged matrix judge (proof/qnx_matrix_oracle.py).
These checks are added to it: the policy was pushed and could not be pushed
again, the supervisor ran as fw_supervisor_t, and every driver generation that
ran reached the supervisor as fw_driver_t.

The device probe is judged on its own: each direct device operation, in its own
process, under four identities (root with no type, root as fw_driver_t, uid 48001
with no type, uid 48001 as fw_driver_t), with the host reading the device's
command register and VT-d context before and after.
"""

import json
import re
from pathlib import Path

from proof import qnx_matrix_oracle as matrix_oracle
from proof.qnx_matrix_oracle import Verdict

SUPERVISOR_TYPE = "fw_supervisor_t"
DRIVER_TYPE = "fw_driver_t"
OPERATIONS = ("pci-config-read", "pci-attach-owner", "map-device-registers", "io-privilege",
              "interrupt-attach", "iommu-object")
IDENTITIES = ("control", "policy-alone", "identity-alone", "deployed")
EDU_IDENTITY = (0x1234, 0x11E8)


def lines_of(run_dir):
    path = Path(run_dir) / "serial-text.log"
    text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    return text.splitlines()


def find(lines, pattern):
    compiled = re.compile(pattern)
    return [match.groups() for match in map(compiled.fullmatch, lines) if match]


def policy_checks(lines, verdict):
    """The push, and that a second push is refused. Returns nothing."""
    verdict.check("policy-pushed", "FW_TEST secpol_push=0" in lines)
    second = find(lines, r"FW_TEST secpol_second_push=(\d+)")
    verdict.check("policy-not-replaceable", len(second) == 1 and second[0][0] != "0", second)


def type_checks(lines, verdict, measurements):
    resolved = find(lines, r"FW secpol self=(\S+) self_id=(\d+) driver_type=(\S+) "
                           r"driver_type_id=(\d+)")
    ok = len(resolved) == 1 and resolved[0][0] == SUPERVISOR_TYPE and resolved[0][2] == DRIVER_TYPE
    verdict.check("supervisor-ran-as-its-type", ok, resolved)
    if not ok:
        return
    driver_id = int(resolved[0][3])
    reported = {int(g): int(t) for g, t in find(lines, r"FW driver_type generation=(\d+) type_id=(\d+)")}
    ran = sorted({int(g) for (g,) in find(lines, r"FW_DRV \S+ generation=(\d+)(?: .*)?")})
    wrong = {g: t for g, t in reported.items() if t != driver_id}
    unreported = [g for g in ran if g not in reported]
    verdict.check("every-driver-generation-had-the-driver-type", not wrong and not unreported,
                  {"wrong": wrong, "unreported": unreported})
    measurements["secpol"] = {"supervisor_type_id": int(resolved[0][1]),
                              "driver_type_id": driver_id, "generations_typed": len(reported)}


def judge_matrix(entry, run_dir):
    verdict = matrix_oracle.judge(entry, run_dir)
    extra = Verdict()
    measurements = {}
    lines = lines_of(run_dir)
    policy_checks(lines, extra)
    type_checks(lines, extra, measurements)
    verdict["checks"].extend(extra.checks)
    verdict["passed"] = bool(verdict["passed"]) and extra.passed
    verdict.setdefault("measurements", {}).update(measurements)
    return verdict


def probe_results(lines):
    """{identity: {operation: "allowed" | "refused:<kind>=<n>" | "did-not-complete:exit=<n>"}}"""
    results = {who: {} for who in IDENTITIES}
    pending = {}
    for line in lines:
        reported = re.fullmatch(r"FW_PROBE op=(\S+) result=(allowed|refused) (errno|pci_err)=(\d+)",
                                line)
        if reported:
            op, result, kind, code = reported.groups()
            pending[op] = "allowed" if result == "allowed" else f"refused:{kind}={code}"
            continue
        ended = re.fullmatch(r"FW_TEST probe who=(\S+) op=(\S+) exit=(\d+)", line)
        if ended:
            who, op, status = ended.groups()
            if who in results:
                results[who][op] = pending.pop(op, f"did-not-complete:exit={status}")
            pending.clear()
    return results


def judge_probe(entry, run_dir):
    verdict = Verdict()
    lines = lines_of(run_dir)
    policy_checks(lines, verdict)
    results = probe_results(lines)
    complete = all(set(results[who]) == set(OPERATIONS) for who in IDENTITIES)
    verdict.check("every-operation-tried-under-every-identity", complete,
                  {who: sorted(results[who]) for who in IDENTITIES})

    def none_allowed(who):
        return complete and all(results[who][op] != "allowed" for op in OPERATIONS)

    verdict.check("control-allowed-every-operation",
                  complete and all(results["control"][op] == "allowed" for op in OPERATIONS),
                  results["control"])
    verdict.check("policy-alone-refused-every-operation", none_allowed("policy-alone"),
                  results["policy-alone"])
    verdict.check("deployed-identity-refused-every-operation", none_allowed("deployed"),
                  results["deployed"])
    records = {}
    path = Path(run_dir) / "checkpoints.jsonl"
    for line in (path.read_text(encoding="ascii").splitlines() if path.exists() else []):
        record = json.loads(line)
        records[record["name"]] = record
    before, after = records.get("probe-before"), records.get("probe-after")
    if verdict.check("device-observed-before-and-after", before and after, sorted(records)):
        same_device = all((r.get("pci") or {}).get("vendor") == EDU_IDENTITY[0] and
                          (r.get("pci") or {}).get("device") == EDU_IDENTITY[1]
                          for r in (before, after))
        verdict.check("device-identity-confirmed-from-host", same_device)
        verdict.check("device-command-and-context-unchanged",
                      before["pci"]["command"] == after["pci"]["command"] and
                      before["context"] == after["context"],
                      {"before": [before["pci"]["command"], before["context"]],
                       "after": [after["pci"]["command"], after["context"]]})
    return {"scenario": entry["id"], "passed": verdict.passed, "checks": verdict.checks,
            "measurements": {"results": results}}


def judge(entry, run_dir):
    if entry["kind"] == "device-probe":
        return judge_probe(entry, run_dir)
    return judge_matrix(entry, run_dir)
