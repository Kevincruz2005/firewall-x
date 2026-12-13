"""Run and judge the native interrupt scenarios.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-irq
    python3 -m proof.qnx_irq --verify DIR     # recompute, compare, write nothing

With --interrupts a driver learns of a finished transfer from the device's
interrupt instead of polling. A killed driver's transfer still raises that
interrupt, refused write or not. Both scenarios replay the crash-outstanding
plan: one under FIREWALL X, one under unsafe immediate reuse as the negative
control. These scenarios are separate from the fault matrix and its rows, which
run with interrupts off.
"""

import argparse
import concurrent.futures
import json
import os
import sys
import tempfile
from pathlib import Path

from proof import qnx_matrix
from proof import qnx_irq_oracle as oracle
from proof.qnx_harness import run as boot

ROOT = Path(__file__).resolve().parent.parent
PCI_LIBRARY = "libpci.so.3.0=lib/libpci.so.3.0\n"
MSI_MODULE = "/lib/dll/pci/pci_cap-0x05.so=lib/dll/pci/pci_cap-0x05.so.3.0\n"


def catalogue():
    scenario = qnx_matrix.scenario
    return [
        scenario("irq-crash-outstanding", [], "protected", "irq-outstanding", 10, kind="irq"),
        scenario("irq-crash-unsafe", [], "negative-control", "irq-outstanding", 10,
                 policy="unsafe", kind="irq"),
    ]


def buildfile(directory):
    """The matrix image plus the module libpci loads to set up MSI."""
    text = (ROOT / "qnx/buildfiles/hardware.build").read_text(encoding="ascii")
    if text.count(PCI_LIBRARY) != 1:
        raise ValueError("hardware.build no longer names libpci once")
    path = directory / "irq.build"
    path.write_text(text.replace(PCI_LIBRARY, PCI_LIBRARY + MSI_MODULE), encoding="ascii")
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
        status = boot(image, directory, accel, 150, qnx_matrix.FINISHED, interrupts=True)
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
        out = Path(tempfile.mkdtemp(prefix="qnx-irq.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    record = qnx_matrix.environment_record(arguments.accel, artifacts, "irq")
    (out / "environment.json").write_text(json.dumps(record, indent=1) + "\n", encoding="ascii")
    print(f"Private QNX interrupt evidence in {out}", flush=True)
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
