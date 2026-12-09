"""Run and judge the drop-in guardian scenario.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-dropin
    python3 -m proof.qnx_dropin --verify DIR     # recompute, compare, write nothing

The unmodified Apache NuttX EDU driver owns its device and its own SMMUMAN domain,
without the FIREWALL X supervisor. Its adaptation layer kills it while the device
is writing into the driver's page. Unguarded runs show where that write lands;
guarded runs wrap the same command in fw-qnx-guardian. It is a race against the
device, so the guarded result is a rate.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from proof import qnx_dropin_oracle as oracle
from proof import qnx_harness

ROOT = Path(__file__).resolve().parent.parent
ENDED = r"FW_TEST scenario_end"
COUNTS = {"unguarded": 3, "guarded": 10}
VENDORED = ROOT / "third_party/nuttx/drivers/pci/pci_qemu_edu.c"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git(*command):
    return subprocess.run(["git", *command], cwd=ROOT, check=True, capture_output=True,
                          text=True, timeout=30).stdout.strip()


def catalogue():
    return [f"{mode}-{index:02d}" for mode, count in COUNTS.items()
            for index in range(1, count + 1)]


def judge_directory(directory, write=True):
    verdict = oracle.judge(directory)
    for name in ("harness-error",):
        if (directory / name).exists():
            verdict["passed"] = False
            verdict["checks"].append({"name": "harness-completed", "passed": False,
                                      "detail": (directory / name).read_text()[:400]})
    if write:
        (directory / "verdict.json").write_text(json.dumps(verdict, indent=1) + "\n",
                                                encoding="ascii")
    return verdict


def execute(name, out, accel, artifacts):
    mode = name.rsplit("-", 1)[0]
    directory = out / name
    directory.mkdir(mode=0o700)
    (directory / "mode").write_text(mode + "\n", encoding="ascii")
    program, guardian = artifacts / "fw-nuttx-edu-dropin", artifacts / "fw-qnx-guardian"
    provenance = {"vendored_driver_sha256": digest(VENDORED), "program_sha256": digest(program),
                  "guardian_sha256": digest(guardian), "commit": git("rev-parse", "HEAD"),
                  "modified_tracked_files": len(git("status", "--porcelain",
                                                    "--untracked-files=no").splitlines())}
    (directory / "provenance.json").write_text(json.dumps(provenance, indent=1) + "\n",
                                               encoding="ascii")
    image = directory / "dropin.ifs"
    environment = dict(os.environ, FIREWALL_DROPIN_PROGRAM=str(program),
                       FIREWALL_DROPIN_GUARDIAN=str(guardian),
                       FIREWALL_DROPIN_CHECKS=str(ROOT / "qnx/tests/nuttx-guarded.sh"),
                       FIREWALL_DROPIN_MODE=str(directory / "mode"))
    try:
        subprocess.run(["mkifs", str(ROOT / "qnx/buildfiles/nuttx-guarded.build"), str(image)],
                       env=environment, check=True, stdout=subprocess.DEVNULL, timeout=120)
        status = qnx_harness.run(image, directory, accel, 90, ENDED)
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    finally:
        if image.exists():
            image.unlink()
    return judge_directory(directory)


def summary(verdicts, out):
    """Pass counts per mode, and every run judged as the other mode, which must fail."""
    result = {}
    for mode in COUNTS:
        runs = [verdict for verdict in verdicts if verdict["mode"] == mode]
        other = "unguarded" if mode == "guarded" else "guarded"
        rejected = sum(not oracle.judge(out / verdict["run"], claimed=other)["passed"]
                       for verdict in runs)
        result[mode] = {"runs": len(runs), "passed": sum(verdict["passed"] for verdict in runs),
                        "rejected_when_judged_as_" + other: rejected}
    return result


def verify(out):
    """Judge every recorded run again and compare with its recorded verdict."""
    problems = []
    found = sorted(path.parent for path in out.glob("*/mode"))
    if [d.name for d in found] != sorted(catalogue()):
        problems.append("runs do not match the catalogue")
    verdicts = []
    for directory in found:
        recomputed = json.loads(json.dumps(judge_directory(directory, write=False)))
        recorded = json.loads((directory / "verdict.json").read_text(encoding="ascii"))
        verdicts.append(recomputed)
        ok = recomputed["passed"] and recomputed == recorded
        if not ok:
            problems.append(f"{directory.name}: failed or differs from the record")
        print(f"{'ok  ' if ok else 'FAIL'} {directory.name}")
    recorded_summary = json.loads((out / "summary.json").read_text(encoding="ascii"))
    totals = summary(verdicts, out)
    if totals != recorded_summary:
        problems.append("summary differs from the record")
    for mode, counts in totals.items():
        rejected = [value for key, value in counts.items() if key.startswith("rejected_")]
        if rejected != [counts["runs"]]:
            problems.append(f"{mode}: a run passed when judged as the other mode")
    print(json.dumps(totals))
    for problem in problems:
        print(problem)
    print("VERIFIED" if not problems else "NOT VERIFIED")
    print("scope: Recomputed from the recorded dumps under the judge in this repository, "
          "without QNX. It does not prove the evidence came from a real run.")
    return 1 if problems else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="kvm")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 5))
    parser.add_argument("--only", help="comma-separated run names, for development")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "build/qnx")
    arguments = parser.parse_args()
    os.umask(0o077)
    if arguments.verify:
        return verify(arguments.verify.resolve())
    names = catalogue()
    if arguments.only:
        wanted = arguments.only.split(",")
        if not set(wanted) <= set(names):
            parser.error("unknown run name")
        names = wanted
    if arguments.out:
        out = arguments.out.resolve()
        out.mkdir(mode=0o700, parents=True)
    else:
        logs = ROOT / "evidence/raw-local"
        logs.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix="qnx-dropin.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    environment = {"qemu": subprocess.run(["qemu-system-x86_64", "--version"], check=True,
                                          capture_output=True, text=True).stdout.splitlines()[0],
                   "accel": arguments.accel}
    (out / "environment.json").write_text(json.dumps(environment, indent=1) + "\n",
                                          encoding="ascii")
    print(f"Private QNX drop-in guardian evidence in {out}", flush=True)
    with concurrent.futures.ProcessPoolExecutor(max_workers=arguments.jobs) as pool:
        verdicts = list(pool.map(execute, names, [out] * len(names),
                                 [arguments.accel] * len(names), [artifacts] * len(names)))
    totals = summary(verdicts, out)
    (out / "summary.json").write_text(json.dumps(totals, indent=1) + "\n",
                                      encoding="ascii")
    for verdict in verdicts:
        print(f"{'ok  ' if verdict['passed'] else 'FAIL'} {verdict['run']} "
              f"{json.dumps(verdict['measurements'])[:300]}")
        for check in verdict["checks"]:
            if not check["passed"]:
                print(f"   failed {check['name']}: {str(check.get('detail', ''))[:300]}")
    print(json.dumps(totals))
    return 0 if all(verdict["passed"] for verdict in verdicts) else 1


if __name__ == "__main__":
    sys.exit(main())
