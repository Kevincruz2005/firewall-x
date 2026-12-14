"""Run and judge the native e1000 receive-custody scenarios.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-nic
    python3 -m proof.qnx_nic --only nic-crash-posted --out DIR
    python3 -m proof.qnx_nic --judge-only DIR
    python3 -m proof.qnx_nic --verify DIR     # recompute, compare, write nothing

A driver posts a receive buffer for its network card and is killed before the
next frame arrives. The host keeps sending numbered frames throughout. The judge
reads guest memory from the paused emulator and asks one question: did a frame
from the wire land in a page that a later driver generation had been given?
These scenarios are separate from the fault matrix and its rows.
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from proof import qnx_matrix
from proof import qnx_nic_oracle as oracle
from proof.qnx_harness import run as boot

ROOT = Path(__file__).resolve().parent.parent
FINISHED = r"FW_TEST scenario_end|FW_CHECKPOINT_TIMEOUT|FW_DRV failed|FW failed_safe"
ENDED = r"FW_TEST scenario_end"


def catalogue(cycles=10):
    scenario = qnx_matrix.scenario
    return [
        scenario("nic-crash-posted", [], "protected", "posted", cycles, kind="nic"),
        scenario("nic-a-unsafe-posted", [], "negative-control", "posted", cycles,
                 kind="nic", policy="unsafe"),
        # A revoke that reports success and removes nothing must be caught by the probe.
        scenario("nic-revoke-ineffective", [], "failed-safe", "posted", 1, kind="nic-hold",
                 injections=["revoke-ineffective"], reason="revocation-not-effective"),
        # A receiver that does not stop: hold, never reuse.
        scenario("nic-drain-timeout", [], "failed-safe", "posted", 1, kind="nic-hold",
                 injections=["drain-timeout"], reason="drain-timeout"),
        # The SMMUMAN defect: attached before the first mapping, the card is unrestricted.
        scenario("nic-unenforced-iommu", [], "attestation-refused", "posted", 1,
                 kind="nic-hold", injections=["attach-first"]),
        scenario("nic-c-dynamic-revoke-ineffective", [], "baseline", "posted", cycles,
                 kind="nic", policy="dynamic", injections=["revoke-ineffective"]),
    ]


def catalogue_wire(cycles=10):
    """The receive-late set: a frame from the wire meets the revoke, not a stopped receiver."""
    scenario = qnx_matrix.scenario
    return [
        scenario("nic-wire-refused", [], "protected", "posted", cycles, kind="nic",
                 injections=["receive-late"]),
        # The causality control: the same window with a revoke that removes nothing.
        scenario("nic-wire-no-revoke", [], "failed-safe", "posted", 1, kind="nic-hold",
                 injections=["revoke-ineffective", "receive-late"],
                 reason="revocation-not-effective"),
    ]


SETS = {"matrix": catalogue, "wire": catalogue_wire}


def judged(directory):
    entry = json.loads((directory / "scenario.json").read_text(encoding="ascii"))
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


def verify(out, which="matrix"):
    """Judge every recorded scenario again and compare with its recorded verdict.

    Shows the recorded evidence supports the verdicts; it cannot show the evidence
    came from a real run. Every scenario of the catalogue must be present and pass.
    """
    problems = []
    found = sorted(path.parent for path in out.glob("*/scenario.json"))
    names = [directory.name for directory in found]
    if sorted(names) != sorted(entry["id"] for entry in SETS[which]()):
        problems.append(f"scenarios {names} do not match the catalogue")
    for directory in found:
        recomputed = json.loads(json.dumps(judged(directory)))
        recorded = json.loads((directory / "verdict.json").read_text(encoding="ascii"))
        if recomputed != recorded:
            problems.append(f"{directory.name}: recomputed verdict differs from the record")
        if not recomputed["passed"]:
            problems.append(f"{directory.name}: did not pass")
        print(f"{'ok  ' if recomputed['passed'] and recomputed == recorded else 'FAIL'} "
              f"{directory.name}")
    for problem in problems:
        print(problem)
    print("VERIFIED" if not problems else "NOT VERIFIED")
    print("scope: Recomputed from the recorded dumps, traces and frame logs under the judge in "
          "this repository, without QNX. It does not prove the evidence came from a real run.")
    return 1 if problems else 0


def execute(entry, out, accel, artifacts):
    directory = out / entry["id"]
    directory.mkdir(mode=0o700)
    (directory / "scenario.json").write_text(json.dumps(entry, indent=2) + "\n", encoding="ascii")
    seconds = min(qnx_matrix.MAX_BOOT_SECONDS, 90 + 4 * entry["cycles"])
    try:
        image = qnx_matrix.build_image(entry, directory, artifacts)
        status = boot(image, directory, accel, seconds,
                      ENDED if entry["kind"] == "nic-hold" else FINISHED, wire=True)
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    return judge_directory(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--judge-only", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="kvm")
    parser.add_argument("--cycles", type=int, default=10, choices=range(1, 51))
    parser.add_argument("--only", help="comma-separated scenario ids")
    parser.add_argument("--set", choices=sorted(SETS), default="matrix",
                        help="matrix: the published scenarios; wire: the receive-late scenarios")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "build/qnx")
    arguments = parser.parse_args()
    os.umask(0o077)
    if arguments.verify:
        return verify(arguments.verify.resolve(), arguments.set)
    if arguments.judge_only:
        out = arguments.judge_only.resolve()
        verdicts = [judge_directory(path.parent) for path in sorted(out.glob("*/scenario.json"))]
    else:
        entries = SETS[arguments.set](arguments.cycles)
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
            prefix = "qnx-nic." if arguments.set == "matrix" else f"qnx-nic-{arguments.set}."
            out = Path(tempfile.mkdtemp(prefix=prefix, dir=logs))
        artifacts = arguments.artifacts.resolve()
        record = qnx_matrix.environment_record(arguments.accel, artifacts, "nic")
        record["artifacts"]["fw-qnx-nic-driver"] = qnx_matrix.file_digest(
            artifacts / "fw-qnx-nic-driver")
        (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
        print(f"Private QNX network evidence in {out}", flush=True)
        verdicts = [execute(entry, out, arguments.accel, artifacts) for entry in entries]
    failed = False
    for verdict in verdicts:
        print(f"{'ok  ' if verdict['passed'] else 'FAIL'} {verdict['scenario']} "
              f"{json.dumps(verdict['measurements'])}")
        for check in verdict["checks"]:
            if not check["passed"]:
                failed = True
                print(f"   failed {check['name']}: {str(check.get('detail', ''))[:300]}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
