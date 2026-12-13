"""Run and judge the combined scenarios: interrupts, security policy and guardian together.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-combined
    python3 -m proof.qnx_combined --verify DIR     # recompute, compare, write nothing

The interrupt scenarios (proof/qnx_irq.py) in one image that also pushes the
FIREWALL X security policy (as proof/qnx_secpol.py) and starts the supervisor
under fw-qnx-guardian. The supervisor runs as fw_supervisor_t with --interrupts,
every driver as fw_driver_t. Judged by the interrupt judge plus the policy and
guardian checks in proof/qnx_combined_oracle.py.
"""

import argparse
import concurrent.futures
import json
import os
import sys
import tempfile
from pathlib import Path

from proof import qnx_matrix
from proof import qnx_combined_oracle as oracle
from proof import qnx_irq
from proof import qnx_secpol
from proof.qnx_harness import run as boot

ROOT = Path(__file__).resolve().parent.parent
GUARD_MARKER = """guard-supervisor={
yes
}
"""


def catalogue():
    scenario = qnx_matrix.scenario
    return [
        scenario("combined-crash-outstanding", [], "protected", "irq-outstanding", 10, kind="irq"),
        scenario("combined-crash-unsafe", [], "negative-control", "irq-outstanding", 10,
                 policy="unsafe", kind="irq"),
        # The supervisor itself killed with a transfer pending; the guardian must stop it.
        scenario("combined-supervisor-termination", ["supervisor-termination"], "guarded",
                 "outstanding", 1, kind="supervisor-death-guarded",
                 injections=["die-after-submit"]),
    ]


def buildfile(directory):
    """The interrupt image plus the policy files and the guardian marker."""
    path = directory / "combined.build"
    text = qnx_irq.buildfile(directory).read_text(encoding="ascii")
    path.write_text(text + qnx_secpol.ADDED + GUARD_MARKER, encoding="ascii")
    (directory / "irq.build").unlink()
    return path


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
        image = qnx_matrix.build_image(entry, directory, artifacts, buildfile(directory))
        completes = entry["kind"] == "irq"
        status = boot(image, directory, accel, 150,
                      qnx_matrix.FINISHED if completes else qnx_matrix.ENDED, interrupts=True)
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    finally:
        # Boot images hold QNX binaries; they are never kept.
        image = directory / "scenario.ifs"
        if image.exists():
            image.unlink()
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
        out = Path(tempfile.mkdtemp(prefix="qnx-combined.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    record = qnx_matrix.environment_record(arguments.accel, artifacts, "combined")
    (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
    record["policy_source"] = qnx_matrix.file_digest(ROOT / "qnx/secpol/firewall.te")
    (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
    print(f"Private QNX combined evidence in {out}", flush=True)
    with concurrent.futures.ProcessPoolExecutor(max_workers=2) as pool:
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
