"""Execute every pair of the frozen evaluation set natively, twice.

    source ~/qnx800/qnxsdp-env.sh
    python3 -m ai.ground_truth OUT [--jobs 6] [--accel kvm]

OUT collects one directory per run. Rerunning with the same OUT resumes: runs
that already ended are kept, never repeated.
"""

import argparse
import concurrent.futures
import json
import os
import shutil
import sys
from pathlib import Path

from ai import evalset, nuttx_oracle, nuttx_run, predict

ROOT = Path(__file__).resolve().parent.parent
REPEATS = 2


def build(out):
    """Build the original and every frozen mutant from a verified source."""
    programs = out / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    objects = evalset.build_shim(programs / "shim")
    sources = {"ORIGINAL": evalset.DRIVER}
    for entry in predict.frozen()["mutants"]:
        sources[entry["id"]] = evalset.materialize(entry, programs)
    built = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(evalset.build_driver, source, objects, programs / name): name
                   for name, source in sources.items()}
        for future in concurrent.futures.as_completed(futures):
            ok, output = future.result()
            if not ok:
                raise RuntimeError(f"{futures[future]} did not build: {output[-400:]}")
            built[futures[future]] = programs / futures[future]
    return built


def finished(directory):
    return (directory / "harness-status").exists() or (directory / "harness-error").exists()


def one(job):
    program, scenario, directory, accel = job
    directory = Path(directory)
    if directory.exists() and not finished(directory):
        shutil.rmtree(directory)  # An interrupted run left no result.
    if not directory.exists():
        nuttx_run.execute(program, scenario, directory, accel)
    return str(directory)


def label(directories):
    verdicts = [nuttx_oracle.judge(directory) for directory in directories]
    if any(verdict["status"] != "judged" for verdict in verdicts):
        return {"status": "inconclusive",
                "reason": "; ".join(v.get("reason", "") for v in verdicts if "reason" in v)}
    sets = [verdict["violations"] for verdict in verdicts]
    if any(item != sets[0] for item in sets):
        return {"status": "inconclusive", "reason": f"repeats disagree: {sets}"}
    return {"status": "judged", "violations": sets[0]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--jobs", type=int, default=6)
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    arguments = parser.parse_args()
    os.umask(0o077)
    out = arguments.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    programs = build(out)
    items = ["ORIGINAL"] + [entry["id"] for entry in predict.frozen()["mutants"]]
    pairs = {}
    jobs = []
    for repeat in range(REPEATS):
        for scenario in predict.SCENARIOS:
            for item in items:
                directory = out / "runs" / f"{item}.{scenario}.{repeat}"
                pairs.setdefault(f"{item}|{scenario}", []).append(directory)
                jobs.append((str(programs[item]), scenario, str(directory), arguments.accel))
    (out / "runs").mkdir(exist_ok=True)
    done = 0
    with concurrent.futures.ProcessPoolExecutor(max_workers=arguments.jobs) as pool:
        for _ in pool.map(one, jobs, chunksize=1):
            done += 1
            if done % 250 == 0 or done == len(jobs):
                print(f"{done}/{len(jobs)} runs", flush=True)
    results = {name: label(directories) for name, directories in pairs.items()}
    (out / "ground_truth.json").write_text(
        json.dumps({"accel": arguments.accel, "repeats": REPEATS, "pairs": results}, indent=1) +
        "\n", encoding="utf-8")
    judged = [value for value in results.values() if value["status"] == "judged"]
    print(f"pairs {len(results)} judged {len(judged)} "
          f"violating {sum(bool(v['violations']) for v in judged)} "
          f"inconclusive {len(results) - len(judged)}")


if __name__ == "__main__":
    sys.exit(main())
