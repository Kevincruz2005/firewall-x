"""Run and judge the native driver-rollback scenarios.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-rollback
    python3 -m proof.qnx_rollback --verify DIR     # recompute, compare, write nothing

A faulty update of the EDU example driver is killed with DMA in flight until the
restart breaker opens. With a fallback configured, the supervisor rolls back once
to the known-good driver after the usual verified retirement. These scenarios are
separate from the fault matrix and its rows.
"""

import argparse
import concurrent.futures
import json
import os
import sys
import tempfile
from pathlib import Path

from proof import qnx_matrix
from proof import qnx_rollback_oracle as oracle
from proof.qnx_harness import run as boot

ROOT = Path(__file__).resolve().parent.parent
LIMIT = {"limit": 3, "base_ms": 200, "cap_ms": 400}


def catalogue():
    scenario = qnx_matrix.scenario
    return [
        scenario("rollback-to-known-good", [], "rolled-back", "outstanding", 6,
                 kind="rollback", restart=LIMIT),
        scenario("rollback-fallback-also-fails", [], "failed-safe", "outstanding", 10,
                 kind="rollback-hold", reason="restart-limit", restart=LIMIT),
        scenario("update-without-fallback", [], "failed-safe", "outstanding", 10,
                 kind="update-hold", reason="restart-limit", restart=LIMIT),
    ]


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


def execute(entry, out, accel, artifacts):
    directory = out / entry["id"]
    directory.mkdir(mode=0o700)
    (directory / "scenario.json").write_text(json.dumps(entry, indent=2) + "\n", encoding="ascii")
    try:
        image = qnx_matrix.build_image(entry, directory, artifacts)
        ended = qnx_matrix.FINISHED if entry["kind"] == "rollback" else qnx_matrix.ENDED
        status = boot(image, directory, accel, 120, ended)
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    return judge_directory(directory)


def verify(out):
    """Judge every recorded scenario again and compare with its recorded verdict."""
    problems = []
    found = sorted(path.parent for path in out.glob("*/scenario.json"))
    if sorted(d.name for d in found) != sorted(entry["id"] for entry in catalogue()):
        problems.append("scenarios do not match the catalogue")
    for directory in found:
        recomputed = json.loads(json.dumps(judged(directory)))
        recorded = json.loads((directory / "verdict.json").read_text(encoding="ascii"))
        ok = recomputed["passed"] and recomputed == recorded
        if not ok:
            problems.append(f"{directory.name}: failed or differs from the record")
        print(f"{'ok  ' if ok else 'FAIL'} {directory.name}")
    for problem in problems:
        print(problem)
    print("VERIFIED" if not problems else "NOT VERIFIED")
    print("scope: Recomputed from the recorded dumps and traces under the judge in this "
          "repository, without QNX. It does not prove the evidence came from a real run.")
    return 1 if problems else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="kvm")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 5))
    parser.add_argument("--only", help="comma-separated scenario ids")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "build/qnx")
    arguments = parser.parse_args()
    os.umask(0o077)
    if arguments.verify:
        return verify(arguments.verify.resolve())
    entries = catalogue()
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
        out = Path(tempfile.mkdtemp(prefix="qnx-rollback.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    record = qnx_matrix.environment_record(arguments.accel, artifacts, "rollback")
    record["artifacts"]["fw-qnx-edu-driver-update"] = qnx_matrix.file_digest(
        artifacts / "fw-qnx-edu-driver-update")
    (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
    print(f"Private QNX rollback evidence in {out}", flush=True)
    with concurrent.futures.ProcessPoolExecutor(max_workers=arguments.jobs) as pool:
        verdicts = list(pool.map(execute, entries, [out] * len(entries),
                                 [arguments.accel] * len(entries), [artifacts] * len(entries)))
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
