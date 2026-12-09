"""Run the native matrix, and a device probe, under the FIREWALL X security policy.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-secpol
    python3 -m proof.qnx_secpol --verify DIR     # recompute, compare, write nothing

The image is the matrix image (qnx/buildfiles/hardware.build) with three files
added: the compiled policy (qnx/secpol/firewall.te), secpolpush and the device
probe. qnx/tests/hardware.sh pushes the policy when the image carries it. All 37
matrix scenarios run, with the supervisor as fw_supervisor_t and every driver as
fw_driver_t, judged by the unchanged matrix judge plus the policy checks in
proof/qnx_secpol_oracle.py. The device probe is one more scenario.
"""

import argparse
import concurrent.futures
import json
import os
import sys
import tempfile
from pathlib import Path

from proof import qnx_matrix
from proof import qnx_secpol_oracle as oracle
from proof.qnx_harness import run as boot

ROOT = Path(__file__).resolve().parent.parent
ADDED = """
# Added for the security-policy runs (proof/qnx_secpol.py).
secpol.bin=${FIREWALL_QNX_ARTIFACTS}/secpol.bin
secpolpush=bin/secpolpush
fw-qnx-device-probe=${FIREWALL_QNX_ARTIFACTS}/fw-qnx-device-probe
"""


def catalogue():
    probe = qnx_matrix.scenario("secpol-device-probe", [], "probe", "normal", 0,
                                kind="device-probe")
    return qnx_matrix.catalogue("full") + [probe]


def buildfile(out):
    """The matrix build file with the policy files appended; written once per run."""
    path = out / "hardware-secpol.build"
    if not path.exists():
        base = (ROOT / "qnx/buildfiles/hardware.build").read_text(encoding="ascii")
        path.write_text(base + ADDED, encoding="ascii")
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


def execute(entry, out, accel, artifacts, build):
    directory = out / entry["id"]
    directory.mkdir(mode=0o700)
    (directory / "scenario.json").write_text(json.dumps(entry, indent=2) + "\n", encoding="ascii")
    seconds = min(qnx_matrix.MAX_BOOT_SECONDS,
                  60 + 3 * entry["cycles"] * (2 if accel == "tcg" else 1))
    try:
        image = qnx_matrix.build_image(entry, directory, artifacts, build)
        completes = entry["kind"] in ("run", "concurrent") and entry["expect"] != "failed-safe"
        status = boot(image, directory, accel, seconds,
                      qnx_matrix.FINISHED if completes else qnx_matrix.ENDED,
                      2 if entry["kind"] == "concurrent" else 1)
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    finally:
        image = directory / "scenario.ifs"
        if image.exists():
            image.unlink()
    return judge_directory(directory)


def summary(verdicts):
    matrix = [v for v in verdicts if v["definition"]["kind"] != "device-probe"]
    probe = [v for v in verdicts if v["definition"]["kind"] == "device-probe"]
    return {"matrix": {"scenarios": len(matrix), "passed": sum(v["passed"] for v in matrix),
                       "failed": sorted(v["scenario"] for v in matrix if not v["passed"]),
                       "failed_checks": {v["scenario"]: [c["name"] for c in v["checks"]
                                                         if not c["passed"]]
                                         for v in matrix if not v["passed"]}},
            "probe": {v["scenario"]: {"passed": v["passed"],
                                      "failed_checks": [c["name"] for c in v["checks"]
                                                        if not c["passed"]],
                                      "results": v["measurements"]["results"]}
                      for v in probe}}


def verify(out):
    """Judge every recorded scenario again and compare with its recorded verdict."""
    problems = []
    found = sorted(path.parent for path in out.glob("*/scenario.json"))
    if sorted(d.name for d in found) != sorted(entry["id"] for entry in catalogue()):
        problems.append("scenarios do not match the catalogue")
    verdicts = []
    for directory in found:
        recomputed = json.loads(json.dumps(judged(directory)))
        recorded = json.loads((directory / "verdict.json").read_text(encoding="ascii"))
        verdicts.append(recomputed)
        ok = recomputed == recorded
        if not ok:
            problems.append(f"{directory.name}: differs from the record")
        print(f"{'same' if ok else 'DIFF'} {'pass' if recomputed['passed'] else 'FAIL'} "
              f"{directory.name}")
    totals = summary(verdicts)
    if totals != json.loads((out / "summary.json").read_text(encoding="ascii")):
        problems.append("summary differs from the record")
    print(json.dumps(totals["matrix"]))
    for problem in problems:
        print(problem)
    print("VERIFIED" if not problems else "NOT VERIFIED")
    print("scope: Recomputed from the recorded logs, dumps and traces under the judges in this "
          "repository, without QNX. It does not prove the evidence came from a real run.")
    return 1 if problems else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="kvm")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 5))
    parser.add_argument("--only", help="comma-separated scenario ids, for development")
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
        out = Path(tempfile.mkdtemp(prefix="qnx-secpol.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    record = qnx_matrix.environment_record(arguments.accel, artifacts, "secpol")
    record["policy_source"] = qnx_matrix.file_digest(ROOT / "qnx/secpol/firewall.te")
    (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
    build = buildfile(out)
    print(f"Private QNX security-policy evidence in {out}", flush=True)
    with concurrent.futures.ProcessPoolExecutor(max_workers=arguments.jobs) as pool:
        verdicts = list(pool.map(execute, entries, [out] * len(entries),
                                 [arguments.accel] * len(entries), [artifacts] * len(entries),
                                 [build] * len(entries)))
    totals = summary(verdicts)
    (out / "summary.json").write_text(json.dumps(totals, indent=1) + "\n", encoding="ascii")
    for verdict in verdicts:
        print(f"{'ok  ' if verdict['passed'] else 'FAIL'} {verdict['scenario']}")
        for check in verdict["checks"]:
            if not check["passed"]:
                print(f"   failed {check['name']}: {str(check.get('detail', ''))[:300]}")
    print(json.dumps(totals["matrix"]))
    return 0 if totals["matrix"]["failed"] == [] else 1


if __name__ == "__main__":
    sys.exit(main())
