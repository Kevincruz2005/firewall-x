"""Run the NuttX EDU driver before and after a fix for its early buffer release.

    source ~/qnx800/qnxsdp-env.sh
    python3 -m ai.fix_check OUT [--jobs 4] [--accel kvm]
    python3 -m ai.fix_check --verify OUT     # judge again, compare, no QNX

The blind AI predictor said, from the source alone, that a spurious interrupt
during the driver's last DMA wait frees the buffer while the device is still
writing it (ai/eval/predictions/chunk-1.json, ORIGINAL). The interrupt handler
posts its semaphore for every interrupt, and the DMA test treats each post as
completion. third_party/nuttx/patches/0001-wait-for-dma-completion.patch keeps
waiting while the DMA command register reports the transfer as running, as
QEMU's EDU specification documents. This check is not part of the AI
evaluation's pre-registration; it was added after that evaluation was scored.

Both drivers run every scenario of the evaluation twice under the evaluation's
harness (ai/nuttx_run.py) and judge (ai/nuttx_oracle.py), unchanged.
"""

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
from pathlib import Path

from ai import evalset, ground_truth, nuttx_oracle
from ai.predict import SCENARIOS

ROOT = Path(__file__).resolve().parent.parent
PATCH = ROOT / "third_party/nuttx/patches/0001-wait-for-dma-completion.patch"
REPEATS = 2
DRIVERS = ("ORIGINAL", "FIXED")


def build(out):
    programs = out / "programs"
    programs.mkdir(parents=True)
    fixed = programs / "pci_qemu_edu-fixed.c"
    fixed.write_bytes(evalset.DRIVER.read_bytes())
    subprocess.run(["patch", "--quiet", str(fixed), str(PATCH)], check=True)
    objects = evalset.build_shim(programs / "shim")
    built = {}
    for name, source in (("ORIGINAL", evalset.DRIVER), ("FIXED", fixed)):
        ok, output = evalset.build_driver(source, objects, programs / name)
        if not ok:
            raise RuntimeError(f"{name} did not build: {output[-400:]}")
        built[name] = programs / name
    return built


def run_dirs(out, driver, scenario):
    return [out / "runs" / f"{driver}.{scenario}.{repeat}" for repeat in range(1, REPEATS + 1)]


def summarize(out):
    labels = {driver: {scenario: ground_truth.label(run_dirs(out, driver, scenario))
                       for scenario in SCENARIOS} for driver in DRIVERS}
    truth = json.loads((ROOT / "ai/eval/ground_truth.json").read_text())["pairs"]
    checks = {
        "fixed-clean-in-every-scenario": all(
            label["status"] == "judged" and not label["violations"]
            for label in labels["FIXED"].values()),
        "original-reproduces-the-recorded-ground-truth": all(
            labels["ORIGINAL"][s]["status"] == "judged" and
            sorted(labels["ORIGINAL"][s]["violations"]) ==
            sorted(truth[f"ORIGINAL|{s}"]["violations"]) for s in SCENARIOS),
        "original-is-not-clean": any(
            label.get("violations") for label in labels["ORIGINAL"].values()),
    }
    return {"labels": labels, "checks": checks, "passed": all(checks.values())}


def verify(out):
    recorded = json.loads((out / "summary.json").read_text())
    recomputed = json.loads(json.dumps(summarize(out)))
    ok = recomputed["passed"] and recomputed == recorded
    for name, passed in recomputed["checks"].items():
        print(f"{'ok  ' if passed else 'FAIL'} {name}")
    for driver in DRIVERS:
        labels = recomputed["labels"][driver]
        clean = sum(1 for l in labels.values() if l["status"] == "judged" and not l["violations"])
        other = {s: l.get("violations") or l.get("reason", l["status"])
                 for s, l in labels.items() if l["status"] != "judged" or l["violations"]}
        print(f"{driver}: {clean} of {len(SCENARIOS)} scenarios clean {other or ''}")
    print("VERIFIED" if ok else "NOT VERIFIED")
    print("scope: Recomputed from the recorded dumps and traces under the evaluation's judge in this "
          "repository, without QNX. It does not prove the evidence came from a real run.")
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    arguments = parser.parse_args()
    out = arguments.out.resolve()
    if arguments.verify:
        return verify(out)
    os.umask(0o077)
    out.mkdir(mode=0o700, parents=True)
    status = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT,
                            capture_output=True, text=True).stdout
    environment = {
        "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                 text=True).stdout.strip(),
        "modified_tracked_files": len(status.splitlines()),
        "qemu": subprocess.run(["qemu-system-x86_64", "--version"], capture_output=True,
                               text=True).stdout.splitlines()[0],
        "accel": arguments.accel,
        "patch_sha256": __import__("hashlib").sha256(PATCH.read_bytes()).hexdigest(),
        "driver_sha256": __import__("hashlib").sha256(evalset.DRIVER.read_bytes()).hexdigest(),
    }
    (out / "environment.json").write_text(json.dumps(environment, indent=1) + "\n")
    programs = build(out)
    (out / "runs").mkdir()
    jobs = [(str(programs[driver]), scenario, str(directory), arguments.accel)
            for driver in DRIVERS for scenario in SCENARIOS
            for directory in run_dirs(out, driver, scenario)]
    with concurrent.futures.ProcessPoolExecutor(max_workers=arguments.jobs) as pool:
        list(pool.map(ground_truth.one, jobs, chunksize=1))
    for directory in (out / "runs").iterdir():
        (directory / "verdict.json").write_text(json.dumps(nuttx_oracle.judge(directory), indent=1) + "\n")
    summary = summarize(out)
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    return verify(out)


if __name__ == "__main__":
    sys.exit(main())
