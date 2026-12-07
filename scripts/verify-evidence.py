#!/usr/bin/env python3
"""Recompute every verdict of a native matrix run from its recorded evidence.

    python3 scripts/verify-evidence.py RUN_DIR [--issue-certificates] [--write-manifest] [--receipt FILE]

Needs only Python 3 and this repository. It does not need QNX, QEMU or a
network. The judge reads the memory dumps, the IOMMU page-table observations
and the emulator's VT-d trace that the harness recorded, and decides each
scenario again. The script then compares those fresh verdicts, the nineteen
mandatory rows and the per-policy counts with what the run recorded when it
finished, and exits 0 only if everything matches and the run is accepted.

What this proves: the recorded verdicts follow from the recorded evidence
under the judge in this repository. What it cannot prove: that the evidence
came from a real QNX run. A manifest (MANIFEST.sha256) makes later edits to
the files detectable, but only a manifest the reader obtained from somewhere
the run's author could not alter says anything about the files before that.
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from proof import fault_matrix, handoff_certificate, qnx_matrix  # noqa: E402

MANIFEST = "MANIFEST.sha256"
SKIPPED_SUFFIXES = (".ifs",)  # Boot images are inputs to the guest, not evidence the judge reads.


def digest(path):
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


def evidence_files(run_dir):
    found = []
    for directory, _, names in os.walk(run_dir):
        for name in names:
            path = Path(directory) / name
            relative = path.relative_to(run_dir).as_posix()
            if name == MANIFEST or name.endswith(SKIPPED_SUFFIXES):
                continue
            found.append(relative)
    return sorted(found)


def write_manifest(run_dir):
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines = [f"# written {stamp} by verify-evidence.py --write-manifest, after the run finished"]
    lines += [f"{digest(run_dir / name)}  {name}" for name in evidence_files(run_dir)]
    (run_dir / MANIFEST).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines) - 1


def check_manifest(run_dir):
    """Return (state, details). State is 'absent', 'intact' or 'changed'."""
    path = run_dir / MANIFEST
    if not path.exists():
        return "absent", []
    recorded = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            value, name = line.split("  ", 1)
            recorded[name] = value
    problems = []
    present = set(evidence_files(run_dir))
    for name in sorted(set(recorded) - present):
        problems.append(f"missing: {name}")
    for name in sorted(present - set(recorded)):
        problems.append(f"not in manifest: {name}")
    for name in sorted(present & set(recorded)):
        if digest(run_dir / name) != recorded[name]:
            problems.append(f"changed: {name}")
    return ("changed" if problems else "intact"), problems


def check_names(checks):
    return sorted((item["name"], bool(item["passed"])) for item in checks)


def compare_verdict(recorded, fresh):
    """Differences between a verdict stored with the run and one recomputed now."""
    problems = []
    if bool(recorded.get("passed")) != bool(fresh["passed"]):
        problems.append(f"passed: recorded {recorded.get('passed')}, recomputed {fresh['passed']}")
    if check_names(recorded.get("checks", [])) != check_names(fresh["checks"]):
        problems.append("the set of checks and their outcomes differs")
    if recorded.get("measurements") != fresh["measurements"]:
        problems.append("measurements differ")
    if recorded.get("trials") != fresh["trials"]:
        problems.append("per-trial records differ")
    return problems


def compare_summary(recorded, fresh):
    """Differences between the matrix summary stored with the run and a fresh one."""
    problems = []
    keep = ("id", "status", "evidence")
    old = [{key: row[key] for key in keep} for row in recorded.get("rows", [])]
    new = [{key: row[key] for key in keep} for row in fresh["rows"]]
    if old != new:
        problems.append("the nineteen mandatory rows differ")
    if recorded.get("policies") != fresh["policies"]:
        problems.append("per-policy counts differ")
    if recorded.get("oracle_sensitivity") != fresh["oracle_sensitivity"]:
        problems.append("judge-sensitivity results differ")
    return problems


CERTIFICATES = "certificates"


def scenario_directories(run_dir):
    return [path for path in sorted(run_dir.iterdir()) if (path / "scenario.json").exists()]


def issue_certificates(run_dir):
    """Write one chain per scenario. Returns (certificate count, {scenario: why it has none})."""
    count, skipped = 0, {}
    for directory in scenario_directories(run_dir):
        try:
            count += len(handoff_certificate.write(directory, directory.name, run_dir / CERTIFICATES))
        except (OSError, ValueError, KeyError, IndexError) as error:
            skipped[directory.name] = f"{type(error).__name__}: {error}"
    return count, skipped


def check_certificates(run_dir):
    """Compare stored handoff certificates with fresh ones.

    Returns (count, problems, skipped). A scenario whose chain file is missing,
    or a chain file for a scenario that does not exist, is a problem.
    """
    directory = run_dir / CERTIFICATES
    if not directory.is_dir():
        return None, [], {}
    count, problems, skipped, expected = 0, [], {}, set()
    for scenario in scenario_directories(run_dir):
        try:
            handoff_certificate.issue(scenario, scenario.name)
            expected.add(scenario.name)
        except (OSError, ValueError, KeyError, IndexError) as error:
            skipped[scenario.name] = f"{type(error).__name__}: {error}"
    stored_names = {path.stem for path in directory.glob("*.jsonl")}
    problems += [f"{name}: no stored chain although the evidence yields one" for name in sorted(expected - stored_names)]
    problems += [f"{name}: stored chain for a scenario with no usable evidence" for name in sorted(stored_names - expected)]
    for name in sorted(stored_names & expected):
        stored = handoff_certificate.read(directory / f"{name}.jsonl")
        count += len(stored)
        problems += [f"{name}: {item}" for item in
                     handoff_certificate.recompute(run_dir / name, name, stored)]
    return count, problems, skipped


def verify(run_dir):
    run_dir = run_dir.resolve()
    result = {"run": run_dir.name, "problems": [], "scenarios": []}
    state, details = check_manifest(run_dir)
    result["manifest"] = state
    if state == "changed":
        result["problems"] += [f"manifest {item}" for item in details]
    environment = json.loads((run_dir / "environment.json").read_text(encoding="ascii"))
    result["profile"] = environment.get("profile")
    result["accelerator"] = environment.get("accel")
    result["emulator"] = environment.get("qemu")
    result["run_commit"] = environment.get("commit")

    fresh_summary = fault_matrix.load_native(run_dir)
    result["accepted_by_recomputation"] = bool(fresh_summary["accepted"])
    for scenario in fresh_summary["scenarios"]:
        directory = run_dir / scenario["id"]
        recorded_path = directory / "verdict.json"
        entry = {"id": scenario["id"], "passed": scenario["passed"], "problems": []}
        if recorded_path.exists():
            fresh = qnx_matrix.judged(directory)
            entry["problems"] = compare_verdict(json.loads(recorded_path.read_text()), fresh)
        else:
            entry["problems"] = ["no recorded verdict.json to compare with"]
        result["scenarios"].append(entry)
        result["problems"] += [f"{scenario['id']}: {item}" for item in entry["problems"]]
    matrix_path = run_dir / "matrix.json"
    if matrix_path.exists():
        result["problems"] += compare_summary(json.loads(matrix_path.read_text()), fresh_summary)
    else:
        result["problems"].append("no recorded matrix.json to compare with")
    result["certificates"], found, result["certificates_skipped"] = check_certificates(run_dir)
    result["problems"] += [f"certificate {item}" for item in found]
    result["rows"] = {row["id"]: row["status"] for row in fresh_summary["rows"]}
    result["policies"] = {key: {name: value[name] for name in
                                ("recovery_trials", "outstanding_at_death", "corrupted_reuse")}
                          for key, value in fresh_summary["policies"].items()}
    result["judge_rejects_relabelled_violations"] = bool(fresh_summary["oracle_rejects_violations"])
    result["verified"] = bool(result["accepted_by_recomputation"] and not result["problems"])
    result["checker_sha256"] = digest(Path(__file__))
    result["scope"] = ("Recomputed from the recorded dumps and traces under the judge in this "
                       "repository, without QNX. It does not prove the evidence came from a real "
                       "run.")
    return result


def report(result, out):
    out.write(f"run {result['run']}  profile {result['profile']}  accelerator {result['accelerator']}\n")
    out.write(f"manifest: {result['manifest']}"
              f"{'' if result['manifest'] != 'absent' else ' (run with --write-manifest to create one)'}\n")
    bad = [item for item in result["scenarios"] if item["problems"] or not item["passed"]]
    out.write(f"scenarios recomputed: {len(result['scenarios'])}; "
              f"passed by recomputation: {sum(item['passed'] for item in result['scenarios'])}; "
              f"differing from the recorded verdict: {sum(bool(item['problems']) for item in result['scenarios'])}\n")
    passed = sum(1 for status in result["rows"].values() if status == "passed")
    out.write(f"mandatory rows passed by recomputation: {passed} of {len(result['rows'])}\n")
    for name, counts in sorted(result["policies"].items()):
        out.write(f"  policy {name}: {counts['recovery_trials']} trials, "
                  f"{counts['outstanding_at_death']} in flight at death, "
                  f"{counts['corrupted_reuse']} corrupted\n")
    if result["certificates"] is not None:
        out.write(f"handoff certificates recomputed and matching: {result['certificates']}"
                  f"; scenarios with none ({len(result['certificates_skipped'])}): "
                  f"{', '.join(sorted(result['certificates_skipped'])) or 'none'}\n")
    out.write(f"judge rejects relabelled violations: {result['judge_rejects_relabelled_violations']}\n")
    for item in result["problems"][:20]:
        out.write(f"  PROBLEM {item}\n")
    if len(result["problems"]) > 20:
        out.write(f"  ... and {len(result['problems']) - 20} more\n")
    for item in bad:
        if not item["problems"]:
            out.write(f"  scenario {item['id']} does not pass\n")
    out.write(("VERIFIED" if result["verified"] else "NOT VERIFIED") + "\n")
    out.write(f"scope: {result['scope']}\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--write-manifest", action="store_true",
                        help="record SHA-256 of every evidence file in the run directory")
    parser.add_argument("--issue-certificates", action="store_true",
                        help="write a hashed handoff certificate chain per scenario to RUN_DIR/certificates")
    parser.add_argument("--receipt", type=Path, help="write the full result as JSON")
    arguments = parser.parse_args(argv)
    if arguments.issue_certificates:
        written, skipped = issue_certificates(arguments.run_dir.resolve())
        print(f"certificates written: {written}; scenarios with none: "
              f"{', '.join(f'{name} ({why})' for name, why in sorted(skipped.items())) or 'none'}")
    if arguments.write_manifest:
        print(f"manifest written: {write_manifest(arguments.run_dir.resolve())} files")
    result = verify(arguments.run_dir)
    report(result, sys.stdout)
    if arguments.receipt:
        arguments.receipt.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
