"""Report the fault matrix from raw evidence: native runs, portable trials and
verified QNX deployment runs. Native results are rejudged here, never copied.
"""

import argparse
import csv
import json
from pathlib import Path

from dashboard.report import render_html
from dashboard.timeline import timeline
from proof import qnx_matrix
from proof.requirements import SCENARIOS
from proof.qnx_supervisor_oracle import verify as verify_qnx_deployment

# Runs whose memory ownership the dashboard shows checkpoint by checkpoint.
TIMELINES = ("a-unsafe-outstanding", "crash-outstanding", "c-dynamic-revoke-ineffective",
             "unenforced-iommu")

HOST_IDS = frozenset({
    "crash-before-submission", "crash-outstanding", "crash-after-transfer",
    "stale-completion", "failed-revocation", "failed-quiescence",
    "restart-during-quarantine", "repeated-crashes", "pool-exhaustion",
    "unauthorized-ipc", "invalid-transition", "duplicate-recovery",
})
BASELINES = (
    ("a", "Deliberately unsafe immediate buffer reuse (negative control)"),
    ("b", "Conventional static SMMUMAN isolation"),
    ("c", "Competent dynamic unmapping plus device drain/reset recovery"),
)
HOST_LABEL = "[HOST-SIM]"
NATIVE_LABEL = "[UNSUPPORTED]"
NATIVE_REASON = "No native matrix run was supplied to this report. Native rows need one."
NATIVE_PASSED = ("Every mandatory native row passed in the supplied run. Release stays blocked on "
                 "eligibility, publication permission and unfinished deliverables.")
NATIVE_FAILED = "The supplied native run does not pass every mandatory row."
HOST_SCOPE = ("Portable recovery, ownership and connection checks. "
              "Transfer checkpoints and transport authentication are modeled.")
MAX_HOST_EVIDENCE_BYTES = 64 * 1024


def nonnegative_integer(value):
    return type(value) is int and value >= 0


def read_host_evidence(path):
    with path.open("rb") as evidence:
        content = evidence.read(MAX_HOST_EVIDENCE_BYTES + 1)
    if len(content) > MAX_HOST_EVIDENCE_BYTES:
        raise ValueError("host evidence exceeds size limit")
    data = json.loads(content)
    if (
        not isinstance(data, dict)
        or type(data.get("schema_version")) is not int
        or data["schema_version"] != 1
        or data.get("label") != HOST_LABEL
        or not nonnegative_integer(data.get("seed"))
        or not nonnegative_integer(data.get("trials"))
        or not isinstance(data.get("scenarios"), list)
    ):
        raise ValueError("expected schema version 1 host-suite evidence with seed and trial count")

    results = {}
    for row in data["scenarios"]:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise ValueError("each host scenario must have a string id")
        scenario_id = row["id"]
        if scenario_id not in HOST_IDS or scenario_id in results:
            raise ValueError(f"unexpected or duplicate host scenario: {scenario_id}")
        if not all(nonnegative_integer(row.get(key)) for key in ("passed", "failed")):
            raise ValueError(f"invalid host counts for {scenario_id}")
        if row["passed"] + row["failed"] == 0:
            raise ValueError(f"no host trials for {scenario_id}")
        results[scenario_id] = {
            "label": HOST_LABEL,
            "passed": row["passed"],
            "failed": row["failed"],
        }
    if not results or sum(row["passed"] + row["failed"] for row in results.values()) != data["trials"]:
        raise ValueError("host trial count disagrees with scenario results")
    return {"label": HOST_LABEL, "seed": data["seed"], "trials": data["trials"]}, results


def measured(native, baseline_id):
    policy = {"a": "unsafe", "b": "static", "c": "dynamic"}[baseline_id]
    return bool(native) and native["policies"].get(policy, {}).get("recovery_trials", 0) > 0


def load_native(run_dir):
    """Rejudge a matrix run directory. Edited scenario definitions are refused."""
    run_dir = run_dir.resolve()
    environment = json.loads((run_dir / "environment.json").read_text(encoding="ascii"))
    if environment.get("profile") not in ("quick", "full"):
        raise ValueError("native run has no recognised profile")
    expected = {entry["id"]: entry for entry in qnx_matrix.catalogue(environment["profile"])}
    verdicts = []
    for identifier, entry in expected.items():
        directory = run_dir / identifier
        if not (directory / "scenario.json").exists():
            continue
        if qnx_matrix.read_definition(directory) != entry:
            raise ValueError(f"native scenario {identifier} does not match the catalogue")
        verdicts.append(qnx_matrix.judged(directory))
    if not verdicts:
        raise ValueError("native run contains no catalogued scenarios")
    summary = qnx_matrix.summarize(run_dir, verdicts)
    complete = len(verdicts) == len(expected)
    probes = {"a-unsafe-outstanding", "b-static-outstanding"}
    if "supervisor-termination-guarded" in expected:
        probes.add("supervisor-termination")
    sensitive = ({item["run"] for item in summary["oracle_sensitivity"]} == probes and
                 len(summary["oracle_sensitivity"]) == len(probes) and
                 all(item["rejected"] for item in summary["oracle_sensitivity"]))
    if not complete:
        for row in summary["rows"]:
            if row["status"] == "passed":
                row["status"] = "partial"
    summary["label"] = "[NATIVE-HW-EMULATED]"
    summary["run_directory"] = run_dir.name
    summary["complete"] = complete
    summary["oracle_rejects_violations"] = sensitive
    # Baseline runs carry no row, so every scenario must also be judged valid.
    summary["accepted"] = (complete and sensitive and all(v["passed"] for v in verdicts) and
                           all(row["status"] == "passed" for row in summary["rows"]))
    summary["protected_recovery_trials"] = sum(
        v["measurements"].get("recovery_trials", 0) for v in verdicts
        if v["definition"]["policy"] == "firewall" and v["definition"]["expect"] == "protected")
    summary["timelines"] = [timeline(run_dir / name) for name in TIMELINES
                            if name in {v["scenario"] for v in verdicts}]
    return summary


def build_report(host_evidence=None, *, qnx_revocation_log=None, qnx_quiescence_log=None,
                 native_run=None):
    metadata, host_results = (None, {}) if host_evidence is None else read_host_evidence(host_evidence)
    deployment = []
    for hold, serial in (("revocation", qnx_revocation_log), ("quiescence", qnx_quiescence_log)):
        if serial is not None:
            try:
                verified = verify_qnx_deployment(serial, hold)
            except (OSError, ValueError) as error:
                raise ValueError(f"QNX {hold} deployment log {serial}: {error}") from error
            deployment.append({
                "id": hold,
                "status": "passed",
                "label": "[NATIVE-HW-EMULATED]",
                "scope": "QNX 8.0 resource-manager IPC, process security and driver lifecycle",
                "device_backend": verified["device_backend"],
                "device_backend_label": HOST_LABEL,
                "hardware_dma_enforcement": verified["hardware_dma_enforcement"],
                "cpu_backing": verified.get("cpu_backing"),
                "verified_cases": verified["verified_cases"],
                "serial_log": str(serial) if serial.is_absolute() else f"./{serial}",
                "serial_sha256": verified["serial_sha256"],
            })
    native = None if native_run is None else load_native(native_run)
    rows = {row["id"]: row for row in native["rows"]} if native else {}
    passed = bool(native) and native["accepted"]
    return {
        "schema_version": 1,
        "release_status": "blocked",
        "native_passed": passed,
        "native_reason": NATIVE_REASON if native is None else NATIVE_PASSED if passed else NATIVE_FAILED,
        "native": native,
        "host_scope": HOST_SCOPE,
        "host_suite": metadata,
        "qnx_deployment": deployment,
        "scenarios": [
            {
                "id": scenario_id,
                "scenario": name,
                "required_outcome": expected,
                "native_status": rows[scenario_id]["status"] if rows else "unresolved",
                "native_label": rows[scenario_id]["label"] if rows else NATIVE_LABEL,
                "native_evidence": rows[scenario_id]["evidence"] if rows else [],
                "host": host_results.get(scenario_id),
            }
            for scenario_id, name, expected in SCENARIOS
        ],
        "baselines": [
            {"id": baseline_id, "name": name,
             "availability": "measured" if measured(native, baseline_id) else "pending",
             "label": "[NATIVE-HW-EMULATED]" if measured(native, baseline_id) else NATIVE_LABEL}
            for baseline_id, name in BASELINES
        ],
    }


def write_report(report, output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "fault_matrix.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    with (output_dir / "fault_matrix.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow([
            "type", "id", "name", "required_outcome", "native_status", "native_label",
            "host_label", "host_passed", "host_failed", "host_scope", "baseline_availability", "release_status",
            "device_backend", "serial_log", "serial_sha256", "cpu_backing",
        ])
        for row in report["scenarios"]:
            host = row["host"] or {}
            writer.writerow([
                "scenario", row["id"], row["scenario"], row["required_outcome"],
                row["native_status"], row["native_label"], host.get("label"), host.get("passed"), host.get("failed"),
                report["host_scope"] if host else "", "", report["release_status"], "", "", "", "",
            ])
        for row in report["baselines"]:
            writer.writerow([
                "baseline", row["id"], row["name"], "", "", row["label"], "", "", "", "",
                row["availability"], report["release_status"], "", "", "", "",
            ])
        for row in report["qnx_deployment"]:
            writer.writerow([
                "qnx-deployment", row["id"], row["scope"], "", row["status"], row["label"],
                row["device_backend_label"], "", "", "", "", report["release_status"],
                row["device_backend"], row["serial_log"], row["serial_sha256"], row["cpu_backing"],
            ])
    (output_dir / "fault_matrix.html").write_text(render_html(report), encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--host-evidence", type=Path)
    parser.add_argument("--qnx-revocation-log", type=Path, help="raw serial log from the deployment revocation image")
    parser.add_argument("--qnx-quiescence-log", type=Path, help="raw serial log from the deployment quiescence image")
    parser.add_argument("--native-run", type=Path, help="run directory written by proof.qnx_matrix")
    parser.add_argument("--require-native", action="store_true",
                        help="fail unless every mandatory native row passed")
    args = parser.parse_args(argv)
    try:
        report = build_report(args.host_evidence, qnx_revocation_log=args.qnx_revocation_log,
                              qnx_quiescence_log=args.qnx_quiescence_log,
                              native_run=args.native_run)
        write_report(report, args.output_dir)
    except (OSError, ValueError, RecursionError) as error:
        parser.error(str(error))
    if args.require_native and not report["native_passed"]:
        parser.exit(1, report["native_reason"] + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
