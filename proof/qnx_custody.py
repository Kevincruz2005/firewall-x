"""Run and judge the custody scenarios: fw-qnx-guardian holds the IOMMU object and the pool.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-custody
    python3 -m proof.qnx_custody --verify DIR     # recompute, compare, write nothing
    python3 -m proof.qnx_custody --set nic ...    # the e1000 network card

With --custody the guardian, not the supervisor, owns the device's SMMUMAN
object and the DMA pool; the supervisor asks it to grant or revoke each page.
When the supervisor dies the device stays behind VT-d translation. These
scenarios are separate from the fault matrix, which runs without custody.
"""

import argparse
import concurrent.futures
import json
import os
import sys
import tempfile
from pathlib import Path

from proof import qnx_matrix
from proof import qnx_custody_oracle as oracle
from proof.qnx_harness import run as boot

ROOT = Path(__file__).resolve().parent.parent


def catalogue():
    scenario = qnx_matrix.scenario
    return [
        scenario("custody-crash-outstanding", [], "protected", "outstanding", 10, kind="custody"),
        scenario("custody-supervisor-death", [], "custody-death", "outstanding", 1,
                 kind="custody-death", injections=["die-after-submit"]),
    ]


def catalogue_nic():
    """The e1000: the guardian also holds the descriptor-ring page; the host sends frames."""
    scenario = qnx_matrix.scenario
    return [
        scenario("nic-custody-crash", [], "protected", "posted", 10, kind="nic-custody"),
        scenario("nic-custody-wire", [], "protected", "posted", 10, kind="nic-custody",
                 injections=["receive-late"]),
        scenario("nic-custody-supervisor-death", [], "custody-death", "posted", 1,
                 kind="nic-custody-death", injections=["die-after-submit"]),
        # The contrast, same build in its default mode: the supervisor owns the object.
        scenario("nic-supervisor-death", [], "nic-death-default", "posted", 1,
                 kind="nic-supervisor-death", injections=["die-after-submit"]),
        scenario("nic-supervisor-death-guarded", [], "nic-death-default", "posted", 1,
                 kind="nic-supervisor-death-guarded", injections=["die-after-submit"]),
    ]


SETS = {"edu": catalogue, "nic": catalogue_nic}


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
        status = boot(image, directory, accel, 180 if entry["kind"].startswith("nic") else 150,
                      qnx_matrix.ENDED, wire=entry["kind"].startswith("nic"),
                      receiver=entry["kind"].startswith("nic"))
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    return judge_directory(directory)


def compare(directory, judge):
    """Judge one recorded scenario again; it must pass and match its record."""
    recomputed = json.loads(json.dumps(judge(directory)))
    recorded = json.loads((directory / "verdict.json").read_text(encoding="ascii"))
    return recomputed["passed"] and recomputed == recorded


def verify_nic(out):
    """The e1000 set: every scenario passes and matches its record, every supervisor
    death (the run of record and repeats/) passes, and the custody death judge rejects
    both default-mode contrast runs, which must show pass-through."""
    problems = []
    found = sorted(path.parent for path in out.glob("*/scenario.json"))
    if sorted(d.name for d in found) != sorted(entry["id"] for entry in catalogue_nic()):
        problems.append("scenarios do not match the catalogue")
    for directory in found:
        ok = compare(directory, judged)
        if not ok:
            problems.append(f"{directory.name}: failed or differs from the record")
        print(f"{'ok  ' if ok else 'FAIL'} {directory.name}")
    name = "nic-custody-supervisor-death"
    deaths = [out / name] + sorted(out.glob(f"repeats/*/{name}"))
    passed = sum(1 for directory in deaths if directory.exists() and compare(directory, judged))
    print(f"network-card custody supervisor deaths passing: {passed} of {len(deaths)}")
    if passed != len(deaths):
        problems.append("a custody supervisor death failed or differs from the record")
    death = next(entry for entry in catalogue_nic() if entry["id"] == name)
    for contrast in ("nic-supervisor-death", "nic-supervisor-death-guarded"):
        directory = out / contrast
        if not directory.exists():
            continue
        context = json.loads((directory / "verdict.json").read_text())["measurements"].get(
            "context_just_after_death", {})
        rejected = not oracle.judge(death, directory)["passed"]
        ok = rejected and context.get("translation_type") == 2
        print(f"{'ok  ' if ok else 'FAIL'} contrast {contrast}: pass-through after the death, "
              f"rejected by the custody judge")
        if not ok:
            problems.append(f"contrast {contrast} does not hold")
    for problem in problems:
        print(problem)
    print("VERIFIED" if not problems else "NOT VERIFIED")
    print("scope: Recomputed from the recorded dumps, traces and frame logs under the judge in "
          "this repository, without QNX. It does not prove the evidence came from a real run.")
    return 1 if problems else 0


def verify(out):
    """Judge every recorded scenario again and compare with its recorded verdict.

    The archive holds the run of record (the catalogue), repeats/ (further runs of
    the supervisor death) and contrast/ (the same build in its default mode, where
    the supervisor owns the object): the custody death judge must reject those.
    """
    problems = []
    found = sorted(path.parent for path in out.glob("*/scenario.json"))
    if sorted(d.name for d in found) != sorted(entry["id"] for entry in catalogue()):
        problems.append("scenarios do not match the catalogue")
    for directory in found:
        ok = compare(directory, judged)
        if not ok:
            problems.append(f"{directory.name}: failed or differs from the record")
        print(f"{'ok  ' if ok else 'FAIL'} {directory.name}")
    deaths = [out / "custody-supervisor-death"] + sorted(out.glob("repeats/*/custody-supervisor-death"))
    passed = sum(1 for directory in deaths if directory.exists() and compare(directory, judged))
    print(f"custody supervisor deaths passing: {passed} of {len(deaths)}")
    if passed != len(deaths):
        problems.append("a custody supervisor death failed or differs from the record")
    death = next(entry for entry in catalogue() if entry["id"] == "custody-supervisor-death")
    for name in ("supervisor-termination", "supervisor-termination-guarded"):
        directory = out / "contrast" / name
        if not directory.exists():
            problems.append(f"contrast {name} missing")
            continue
        default_ok = compare(directory, qnx_matrix.judged)
        context = json.loads((directory / "verdict.json").read_text())["measurements"].get(
            "context_just_after_death", {})
        rejected = not oracle.judge(death, directory)["passed"]
        ok = default_ok and rejected and context.get("translation_type") == 2
        print(f"{'ok  ' if ok else 'FAIL'} contrast {name}: default mode passes its own judge, "
              f"pass-through after the death, rejected by the custody judge")
        if not ok:
            problems.append(f"contrast {name} does not hold")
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
    parser.add_argument("--set", choices=sorted(SETS), default="edu")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "build/qnx")
    arguments = parser.parse_args()
    os.umask(0o077)
    if arguments.verify:
        return (verify_nic if arguments.set == "nic" else verify)(arguments.verify.resolve())
    entries = SETS[arguments.set]()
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
        out = Path(tempfile.mkdtemp(prefix="qnx-custody.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    record = qnx_matrix.environment_record(arguments.accel, artifacts, "custody")
    (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
    print(f"Private QNX custody evidence in {out}", flush=True)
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
