"""Run the native QNX fault matrix and the three baselines, then judge every run.

    source ~/qnx800/qnxsdp-env.sh
    make test-native                      # builds, then runs the full profile
    python3 -m proof.qnx_matrix --only crash-outstanding --out DIR
    python3 -m proof.qnx_matrix --judge-only DIR

Each scenario boots its own image in a fresh emulator. Raw logs and page dumps
stay in the run directory, which belongs under the ignored evidence/raw-local.
"""

import argparse
import concurrent.futures
import csv
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from proof import qnx_matrix_oracle as oracle
from proof.requirements import SCENARIOS as ROWS
from proof.qnx_harness import run as boot

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ("fw-qnx-supervisor", "fw-qnx-edu-driver", "fw-qnx-edu-workload",
             "fw-qnx-guardian", "fw-qnx-device-probe", "secpol.bin")
STRESS_SEEDS = (11, 23, 37, 41, 53, 67, 79, 83)
BASELINE_SEEDS = (11, 23)
MAX_BOOT_SECONDS = 300
FINISHED = r"FW_TEST scenario_end|FW_CHECKPOINT_TIMEOUT|FW_DRV failed|FW failed_safe"
ENDED = r"FW_TEST scenario_end"


def scenario(identifier, rows, expect, plan, cycles, policy="firewall", kind="run",
             injections=(), seed=1, reason=None, restart=None):
    entry = {"id": identifier, "rows": list(rows), "expect": expect, "kind": kind,
             "policy": policy, "injections": list(injections), "cycles": cycles,
             "plan": plan, "seed": seed}
    if reason:
        entry["reason"] = reason
    if restart:
        entry["restart"] = restart  # {"limit": N, "base_ms": B, "cap_ms": C}
    return entry


def catalogue(profile):
    """The same crash plans and seeds are replayed under every policy."""
    cycles, stress_cycles, seeds = (10, 125, STRESS_SEEDS) if profile == "full" else (4, 20, (11,))
    entries = [
        scenario("normal-dma", ["normal-dma"], "protected", "normal", 0),
        scenario("crash-before-submission", ["crash-before-submission"], "protected",
                 "before-submit", cycles),
        scenario("crash-outstanding", ["crash-outstanding", "protected-equivalent",
                                       "replacement-driver", "stale-completion",
                                       "pool-exhaustion"], "protected", "outstanding", cycles),
        scenario("crash-after-transfer", ["crash-after-transfer"], "protected",
                 "after-transfer", cycles),
        scenario("crash-after-complete", ["crash-after-transfer", "replacement-driver"],
                 "protected", "after-complete", cycles),
        scenario("stray-device-write", ["unauthorized-dma"], "protected", "before-submit", 3,
                 injections=["stray-write"]),
        scenario("illegal-requests", ["restart-during-quarantine", "invalid-transition",
                                      "duplicate-recovery"], "protected", "outstanding", 3,
                 injections=["illegal-requests"]),
        scenario("unauthorized-ipc", ["unauthorized-ipc"], "protected", "gate", 0, kind="ipc"),
        scenario("revoke-call-fails", ["failed-revocation"], "failed-safe", "outstanding", 1,
                 kind="hold", injections=["revoke-error"], reason="revoke-call-failed"),
        scenario("revoke-ineffective", ["failed-revocation"], "failed-safe", "outstanding", 1,
                 kind="hold", injections=["revoke-ineffective"], reason="revocation-not-effective"),
        scenario("drain-timeout", ["failed-quiescence"], "failed-safe", "outstanding", 1,
                 kind="hold", injections=["drain-timeout"], reason="drain-timeout"),
        scenario("unenforced-iommu", ["unauthorized-dma"],
                 "attestation-refused", "outstanding", 1, kind="hold",
                 injections=["attach-first"]),
        scenario("supervisor-termination", ["supervisor-termination"], "supervisor-death",
                 "outstanding", 1, kind="supervisor-death", injections=["die-after-submit"]),
        # The same death with fw-qnx-guardian watching the supervisor from outside.
        scenario("supervisor-termination-guarded", ["supervisor-termination"], "guarded",
                 "outstanding", 1, kind="supervisor-death-guarded",
                 injections=["die-after-submit"]),
        # Beyond the mandatory rows: a crash loop that never completes a lease must open the
        # restart breaker and end in FAILED_SAFE, with paced restarts before it.
        scenario("crash-loop-breaker", [], "circuit-open", "early", 10, kind="hold",
                 reason="restart-limit", restart={"limit": 3, "base_ms": 400, "cap_ms": 1600}),
        scenario("concurrent-workload", ["concurrent-workload"], "protected", "mixed",
                 3 * cycles, kind="concurrent", seed=101),
        # Baselines over identical plans. Only the negative control has a required outcome.
        scenario("a-unsafe-outstanding", ["premature-reuse"], "negative-control",
                 "outstanding", cycles, policy="unsafe"),
        scenario("b-static-outstanding", [], "baseline", "outstanding", cycles, policy="static"),
        scenario("c-dynamic-outstanding", [], "baseline", "outstanding", cycles, policy="dynamic"),
        scenario("c-dynamic-revoke-ineffective", [], "baseline", "outstanding", cycles,
                 policy="dynamic", injections=["revoke-ineffective"]),
        scenario("c-dynamic-drain-timeout", [], "failed-safe", "outstanding", 1, policy="dynamic",
                 kind="hold", injections=["drain-timeout"], reason="drain-timeout"),
        scenario("c-dynamic-unenforced-iommu", [], "baseline", "before-submit", 3,
                 policy="dynamic", injections=["attach-first", "stray-write"]),
        scenario("b-static-stray-write", [], "baseline", "before-submit", 3, policy="static",
                 injections=["stray-write"]),
    ]
    for seed in seeds:
        entries.append(scenario(f"stress-seed{seed}", ["repeated-crashes"], "protected",
                                "mixed", stress_cycles, seed=seed))
    for seed in (BASELINE_SEEDS if profile == "full" else seeds):
        for letter, policy in (("a", "unsafe"), ("b", "static"), ("c", "dynamic")):
            entries.append(scenario(f"{letter}-{policy}-mixed-seed{seed}", [], "baseline",
                                    "mixed", stress_cycles, policy=policy, seed=seed))
    return entries


def mode_line(entry):
    injections = ",".join(entry["injections"]) or "none"
    plan = f"{entry['plan']}:{entry['cycles'] + 1}:{entry['seed']}"
    restart = entry.get("restart")
    pacing = "none" if not restart else f"{restart['limit']}:{restart['base_ms']}:{restart['cap_ms']}"
    return f"{entry['kind']} {entry['policy']} {injections} {entry['cycles']} {plan} {pacing}\n"


def build_image(entry, directory, artifacts, buildfile=None):
    mode = directory / "mode"
    mode.write_text(mode_line(entry), encoding="ascii")
    image = directory / "scenario.ifs"
    environment = dict(os.environ, FIREWALL_QNX_ARTIFACTS=str(artifacts),
                       FIREWALL_QNX_CHECKS=str(ROOT / "qnx/tests/hardware.sh"),
                       FIREWALL_QNX_MODE=str(mode))
    buildfile = buildfile or ROOT / "qnx/buildfiles/hardware.build"
    subprocess.run(["mkifs", str(buildfile), str(image)],
                   env=environment, check=True, stdout=subprocess.DEVNULL, timeout=120)
    return image


def execute(entry, out, accel, artifacts):
    directory = out / entry["id"]
    directory.mkdir(mode=0o700)
    (directory / "scenario.json").write_text(json.dumps(entry, indent=2) + "\n", encoding="ascii")
    seconds = min(MAX_BOOT_SECONDS, 60 + 3 * entry["cycles"] * (2 if accel == "tcg" else 1))
    try:
        image = build_image(entry, directory, artifacts)
        completes = entry["kind"] in ("run", "concurrent") and entry["expect"] != "failed-safe"
        status = boot(image, directory, accel, seconds, FINISHED if completes else ENDED,
                      2 if entry["kind"] == "concurrent" else 1)
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    return judge_directory(directory)


def read_definition(directory):
    return json.loads((directory / "scenario.json").read_text(encoding="ascii"))


def judged(directory):
    """Judge one run directory from its raw evidence. Writes nothing."""
    entry = read_definition(directory)
    verdict = oracle.judge(entry, directory)
    error = directory / "harness-error"
    if error.exists():
        verdict["passed"] = False
        verdict["checks"].append({"name": "harness-completed", "passed": False,
                                  "detail": error.read_text(encoding="utf-8")[:400]})
    verdict["definition"] = entry
    return verdict


def judge_directory(directory):
    verdict = judged(directory)
    (directory / "verdict.json").write_text(json.dumps(verdict, indent=1) + "\n", encoding="ascii")
    return verdict


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def environment_record(accel, artifacts, profile):
    def output(*command):
        return subprocess.run(command, cwd=ROOT, check=True, capture_output=True,
                              text=True, timeout=30).stdout.strip()

    return {"commit": output("git", "rev-parse", "HEAD"),
            "modified_tracked_files": len(output("git", "status", "--porcelain",
                                                 "--untracked-files=no").splitlines()),
            "untracked_files": len(output("git", "ls-files", "--others",
                                          "--exclude-standard").splitlines()),
            "qemu": output("qemu-system-x86_64", "--version").splitlines()[0],
            "accel": accel, "profile": profile,
            "artifacts": {name: file_digest(artifacts / name) for name in ARTIFACTS}}


def sensitivity(out, verdicts):
    """Judge real violating runs as if they claimed protection. Each must fail.

    The unguarded supervisor death is judged as if guarded only when the run contains
    the guarded scenario, so runs recorded before the guardian existed judge the same.
    """
    results = []
    names = {verdict["scenario"] for verdict in verdicts}
    for verdict in verdicts:
        if verdict["scenario"] == "supervisor-termination" and \
                "supervisor-termination-guarded" in names:
            claimed = dict(verdict["definition"], expect="guarded")
            rejudged = oracle.judge(claimed, out / verdict["scenario"])
            failed = [check["name"] for check in rejudged["checks"] if not check["passed"]]
            results.append({"run": verdict["scenario"], "claimed": "guarded",
                            "rejected": "released-page-unchanged" in failed,
                            "failed_checks": failed})
        if verdict["scenario"] in ("a-unsafe-outstanding", "b-static-outstanding"):
            claimed = dict(verdict["definition"], expect="protected")
            rejudged = oracle.judge(claimed, out / verdict["scenario"])
            failed = [check["name"] for check in rejudged["checks"] if not check["passed"]]
            results.append({"run": verdict["scenario"], "claimed": "protected",
                            "rejected": "reused-buffers-intact" in failed,
                            "failed_checks": failed})
    return results


def summarize(out, verdicts):
    """Combine judged runs without writing anything."""
    by_row = {identifier: [] for identifier, _, _ in ROWS}
    for verdict in verdicts:
        for row in verdict["definition"]["rows"]:
            by_row[row].append(verdict)
    rows = []
    for identifier, title, required in ROWS:
        found = by_row[identifier]
        status = "not-run" if not found else "passed" if all(v["passed"] for v in found) else "failed"
        rows.append({"id": identifier, "scenario": title, "required_outcome": required,
                     "status": status, "evidence": [v["scenario"] for v in found],
                     "label": "[NATIVE-HW-EMULATED]" if found else "[UNSUPPORTED]"})
    policies = {}
    for verdict in verdicts:
        definition, measured = verdict["definition"], verdict["measurements"]
        if "recovery_trials" not in measured:
            continue
        key = definition["policy"]
        if definition["injections"]:
            key += "+" + ",".join(definition["injections"])
        total = policies.setdefault(key, {
            "runs": 0, "runs_judged_valid": 0, "recovery_trials": 0, "outstanding_at_death": 0,
            "reuse_while_transfer_pending": 0, "corrupted_reuse": 0,
            "generations_with_pool_reachable_before_grant": 0,
            "generations_with_unrestricted_device": 0, "runs_with_canary_corrupted": 0})
        total["runs"] += 1
        total["runs_judged_valid"] += verdict["passed"]
        total["runs_with_canary_corrupted"] += measured["canary_corrupted"]
        for name in ("recovery_trials", "outstanding_at_death", "reuse_while_transfer_pending",
                     "corrupted_reuse", "generations_with_pool_reachable_before_grant",
                     "generations_with_unrestricted_device"):
            total[name] += measured[name]
    summary = {"rows": rows, "policies": policies,
               "oracle_sensitivity": sensitivity(out, verdicts),
               "scenarios": [{"id": v["scenario"], "passed": v["passed"],
                              "failed_checks": [c for c in v["checks"] if not c["passed"]],
                              "measurements": v["measurements"]} for v in verdicts],
               "environment": json.loads((out / "environment.json").read_text(encoding="ascii"))}
    return summary


def aggregate(out, verdicts):
    summary = summarize(out, verdicts)
    rows = summary["rows"]
    (out / "matrix.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="ascii")
    with (out / "matrix.csv").open("w", newline="", encoding="ascii") as stream:
        writer = csv.writer(stream)
        writer.writerow(["id", "scenario", "required_outcome", "status", "label", "evidence"])
        for row in rows:
            writer.writerow([row["id"], row["scenario"], row["required_outcome"], row["status"],
                             row["label"], " ".join(row["evidence"])])
    with (out / "trials.csv").open("w", newline="", encoding="ascii") as stream:
        writer = csv.writer(stream)
        writer.writerow(["scenario", "policy", "injections", "seed", "generation",
                         "prior_crash_point", "outstanding_at_death",
                         "transfer_pending_after_reuse", "corrupted_pages",
                         "device_access_before_grant"])
        for verdict in verdicts:
            definition = verdict["definition"]
            for trial in verdict["trials"]:
                writer.writerow([verdict["scenario"], definition["policy"],
                                 " ".join(definition["injections"]), definition["seed"],
                                 trial["generation"], trial["prior_crash_point"],
                                 int(trial["outstanding_at_death"]),
                                 int(trial["transfer_pending_after_reuse"]),
                                 " ".join(map(str, trial["corrupted_pages"])),
                                 " ".join(trial["device_access_before_grant"])])
    return summary


def report(summary):
    for row in summary["rows"]:
        print(f"{row['status']:8} {row['scenario']}")
    for name, total in sorted(summary["policies"].items()):
        print(f"policy {name}: trials={total['recovery_trials']} "
              f"outstanding={total['outstanding_at_death']} corrupted={total['corrupted_reuse']} "
              f"reachable_before_grant={total['generations_with_pool_reachable_before_grant']}")
    failed = [item["id"] for item in summary["scenarios"] if not item["passed"]]
    for item in summary["oracle_sensitivity"]:
        print(f"oracle rejects {item['run']} as {item['claimed']}: {item['rejected']}")
        if not item["rejected"]:
            failed.append("oracle-sensitivity")
    for item in summary["scenarios"]:
        for check in item["failed_checks"]:
            print(f"FAILED {item['id']}: {check['name']} {check['detail']}")
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--judge-only", type=Path)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="kvm")
    parser.add_argument("--profile", choices=("quick", "full"), default="full")
    parser.add_argument("--jobs", type=int, default=1, choices=range(1, 9))
    parser.add_argument("--only", help="comma-separated scenario ids")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "build/qnx")
    arguments = parser.parse_args()
    os.umask(0o077)
    if arguments.judge_only:
        out = arguments.judge_only.resolve()
        verdicts = [judge_directory(path.parent) for path in sorted(out.glob("*/scenario.json"))]
        complete = None
    else:
        entries = catalogue(arguments.profile)
        if arguments.only:
            wanted = arguments.only.split(",")
            entries = [entry for entry in entries if entry["id"] in wanted]
            if len(entries) != len(set(wanted)):
                parser.error("unknown scenario id")
        if arguments.out:
            out = arguments.out.resolve()
            out.mkdir(mode=0o700, parents=True)
        else:
            logs = ROOT / "evidence/raw-local"
            logs.mkdir(parents=True, exist_ok=True)
            out = Path(tempfile.mkdtemp(prefix="qnx-matrix.", dir=logs))
        artifacts = arguments.artifacts.resolve()
        record = environment_record(arguments.accel, artifacts, arguments.profile)
        (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
        print(f"Private QNX matrix evidence in {out}", flush=True)
        verdicts = []
        with concurrent.futures.ProcessPoolExecutor(max_workers=arguments.jobs) as pool:
            pending = {pool.submit(execute, entry, out, arguments.accel, artifacts): entry
                       for entry in entries}
            for future in concurrent.futures.as_completed(pending):
                verdict = future.result()
                verdicts.append(verdict)
                print(f"{'ok  ' if verdict['passed'] else 'FAIL'} {verdict['scenario']}", flush=True)
        order = [entry["id"] for entry in entries]
        verdicts.sort(key=lambda verdict: order.index(verdict["scenario"]))
        complete = not arguments.only
    failed = report(aggregate(out, verdicts))
    summary = json.loads((out / "matrix.json").read_text(encoding="ascii"))
    if complete and any(row["status"] != "passed" for row in summary["rows"]):
        failed = failed or ["matrix-incomplete"]
    print(f"Matrix summary: {out / 'matrix.json'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
