#!/usr/bin/env python3
"""Model-check proof/tla/FirewallRecovery.tla with TLC and compare with predictions.

    python3 scripts/check-tla.py [--out DIR] [--native RUN_DIR]

Needs Java and tla2tools.jar (TLA2TOOLS=/path/to/tla2tools.jar, default
~/tools/tla/tla2tools.jar). Without them the check is skipped and exits 0, so
`make test` still works on a machine without Java.

PREDICTIONS were reasoned from the C code before TLC was run. Any difference
between a prediction and TLC's answer is a finding about the model or about the
reasoning, and is reported, never tuned away.

Labels: results are [MODEL-CHECKED] for the model only. The optional native
comparison reads recorded [NATIVE-HW-EMULATED] policy totals and reports where
the model and the hardware agree and where they differ.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "proof" / "tla" / "FirewallRecovery.tla"
PAGES, MAX_GEN = "{1, 2}", 3
SAFETY = ("Integrity", "Containment", "ReclaimUnreachable")
ALL = frozenset(SAFETY)
INTEGRITY_LOSS = frozenset({"Integrity", "Containment", "ReclaimUnreachable"})

# (policy, faults, mutations) -> invariants predicted violated. Reasoned from the code.
PREDICTIONS = {}


def predict(policy, faults, mutations, violated):
    PREDICTIONS[(policy, frozenset(faults), frozenset(mutations))] = frozenset(violated)


for fault_set in ((), ("revoke-ineffective",), ("passthrough",), ("drain-timeout",)):
    predict("firewall", fault_set, (), ())
predict("dynamic", (), (), ())
predict("dynamic", ("revoke-ineffective",), (), ("ReclaimUnreachable",))
predict("dynamic", ("passthrough",), (), ("ReclaimUnreachable",))
predict("dynamic", ("drain-timeout",), (), ())
predict("static", (), (), ALL)
predict("unsafe", (), (), ALL)
# Ablations of FIREWALL X. One guard removed alone, and the guards removed together.
predict("firewall", (), ("no-drain",), ("Integrity",))
predict("firewall", (), ("no-probe",), ())
predict("firewall", (), ("no-drain", "no-probe"), ("Integrity",))
predict("firewall", ("revoke-ineffective",), ("no-drain",), ())
predict("firewall", ("revoke-ineffective",), ("no-probe",), ("ReclaimUnreachable",))
predict("firewall", ("revoke-ineffective",), ("no-drain", "no-probe"), ALL)


def name(policy, faults, mutations):
    parts = [policy] + sorted(faults) + [f"mut-{m}" for m in sorted(mutations)]
    return "+".join(parts)


def config(policy, faults, mutations, check):
    def as_set(items):
        return "{" + ", ".join(f'"{item}"' for item in sorted(items)) + "}"
    lines = ["SPECIFICATION Spec", "CONSTANTS", f'    Policy = "{policy}"', f"    Pages = {PAGES}",
             f"    MaxGen = {MAX_GEN}", f"    Faults = {as_set(faults)}",
             f"    Mutations = {as_set(mutations)}"]
    if check in SAFETY:
        lines.append(f"INVARIANT {check}")
    else:
        lines += ["INVARIANT TypeOK", "PROPERTY FailSafeTerminal"]
    return "\n".join(lines) + "\n"


def find_tools():
    jar = Path(os.environ.get("TLA2TOOLS", Path.home() / "tools/tla/tla2tools.jar"))
    java = shutil.which("java")
    return (java, jar) if java and jar.is_file() else (None, jar)


def run_tlc(java, jar, work, policy, faults, mutations, check):
    cfg = work / "run.cfg"
    cfg.write_text(config(policy, faults, mutations, check), encoding="ascii")
    shutil.copy(SPEC, work / SPEC.name)
    command = [java, "-XX:+UseParallelGC", "-cp", str(jar), "tlc2.TLC", "-deadlock", "-workers", "2",
               "-metadir", str(work / "states"), "-config", "run.cfg", SPEC.name]
    done = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=300)
    text = done.stdout + done.stderr
    violated = re.search(r"(Invariant (\w+) is violated|Temporal properties were violated)", text)
    ok = "Model checking completed. No error has been found." in text
    states = re.search(r"(\d+) distinct states found", text)
    if not ok and not violated:
        raise RuntimeError(f"TLC gave no verdict for {name(policy, faults, mutations)} / {check}:\n{text[-800:]}")
    return {"violated": bool(violated), "states": int(states.group(1)) if states else None,
            "log": text}


def tlc_version(log):
    match = re.search(r"TLC2 Version [^\n]+", log)
    return match.group(0) if match else "unknown"


# The abstract counterexample TLC prints for the unsafe policy (see
# evidence/model/logs/unsafe.Integrity.log): Acquire, Start, Crash, AssertSuccess,
# Restart, Acquire, Land. COUNTEREXAMPLE_EVENTS maps each step to a console line.
COUNTEREXAMPLE_EVENTS = (
    ("Acquire g1", r"FW lease generation={g} token=\d+ index=\d+"),
    ("Crash with the transfer in flight", r"FW_DRV dying generation={g} point=outstanding"),
    ("Retire g1", r"FW retirement generation={g} policy=(unsafe|static) outstanding=1 .*"),
    ("Restart as g2", r"FW spawn generation={n} pid=\d+"),
    ("Acquire g2", r"FW lease generation={n} token=\d+ index=\d+"),
)


def corresponds(run_dir):
    """Check that a native run's console lines follow the counterexample's event order, and
    that the final step, the stale write landing in the new owner's page, was observed in the
    paused emulator's memory. This is correspondence, not replay: the harness did not execute
    the model's trace; it injected the same crash and the run followed the same order."""
    import sys as _sys
    _sys.path.insert(0, str(ROOT))
    from proof import qnx_matrix_oracle as oracle
    run = oracle.Run(run_dir)
    deaths, retirements, _, _ = oracle.lifecycle(run)
    followed = landed = in_flight_total = stale_total = 0
    for g in sorted(retirements):
        n = g + 1
        position, ordered = -1, True
        for _, pattern in COUNTEREXAMPLE_EVENTS:
            regex = re.compile(pattern.format(g=g if "{g}" in pattern else n, n=n))
            index = next((i for i, line in enumerate(run.lines) if i > position and regex.fullmatch(line)), None)
            if index is None:
                ordered = False
                break
            position = index
        in_flight = bool(run.checkpoints.get(f"dying-g{g}", {}).get("engine_running"))
        verify = run.checkpoints.get(f"verify-g{n}")
        stale = bool(verify and verify["data"][oracle.VICTIM] == oracle.page(g, oracle.PAYLOAD_KIND))
        in_flight_total += in_flight
        stale_total += in_flight and stale
        if ordered and in_flight:
            followed += 1
            landed += stale
    return {"crashes_with_transfer_in_flight": in_flight_total,
            "stale_write_in_new_owners_page": stale_total,
            "following_the_counterexample_event_order": followed,
            "of_which_stale_write_observed": landed}


def native_comparison(run_dir):
    """Where the model and the recorded hardware totals agree."""
    matrix = json.loads((Path(run_dir) / "matrix.json").read_text())
    totals = matrix["policies"]
    rows = []
    cases = [("unsafe", "unsafe", (), "Integrity"), ("static", "static", (), "Integrity"),
             ("dynamic", "dynamic", (), "Integrity"), ("firewall", "firewall", (), "Integrity"),
             ("dynamic+revoke-ineffective", "dynamic", ("revoke-ineffective",), "Integrity"),
             ("dynamic+revoke-ineffective", "dynamic", ("revoke-ineffective",), "ReclaimUnreachable")]
    for key, policy, faults, invariant in cases:
        predicted = invariant in PREDICTIONS[(policy, frozenset(faults), frozenset())]
        counts = totals[key]
        if invariant == "Integrity":
            observed = counts["corrupted_reuse"] > 0
            basis = f"{counts['corrupted_reuse']} corrupted of {counts['outstanding_at_death']} in flight at death"
        else:
            observed = counts["generations_with_pool_reachable_before_grant"] > 0
            basis = f"pool reachable before grant in {counts['generations_with_pool_reachable_before_grant']} generations"
        rows.append({"native_policy": key, "invariant": invariant, "model_violated": predicted,
                     "native_observed_violation": observed, "agree": predicted == observed,
                     "native_basis": basis})
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, help="write logs and results.json here")
    parser.add_argument("--native", type=Path, help="native matrix run to compare against")
    arguments = parser.parse_args(argv)
    java, jar = find_tools()
    if not java:
        print(f"SKIPPED: Java or tla2tools.jar not found (looked for {jar}). Set TLA2TOOLS to enable.")
        return 0
    results, mismatches = [], []
    out = arguments.out
    if out:
        (out / "logs").mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for (policy, faults, mutations), predicted in PREDICTIONS.items():
            label = name(policy, faults, mutations)
            observed = set()
            for check in SAFETY:
                result = run_tlc(java, jar, work, policy, faults, mutations, check)
                if result["violated"]:
                    observed.add(check)
                if out:
                    (out / "logs" / f"{label}.{check}.log").write_text(result["log"], encoding="utf-8")
            structure = run_tlc(java, jar, work, policy, faults, mutations, "structure")
            if out:
                (out / "logs" / f"{label}.structure.log").write_text(structure["log"], encoding="utf-8")
            entry = {"config": label, "predicted_violated": sorted(predicted),
                     "tlc_violated": sorted(observed), "match": observed == predicted,
                     "type_and_failsafe_hold": not structure["violated"], "states": structure["states"]}
            results.append(entry)
            if not entry["match"] or structure["violated"]:
                mismatches.append(entry)
            print(f"{'ok  ' if entry['match'] and not structure['violated'] else 'DIFF'} {label:55s} "
                  f"violated: {', '.join(sorted(observed)) or '-'}")
    native = native_comparison(arguments.native) if arguments.native else None
    correspondence = []
    if arguments.native:
        for scenario in ("a-unsafe-outstanding", "b-static-outstanding", "crash-outstanding",
                         "c-dynamic-outstanding"):
            found = corresponds(arguments.native / scenario)
            found["scenario"] = scenario
            correspondence.append(found)
            print(f"native {scenario}: {found['crashes_with_transfer_in_flight']} crashes with a transfer in "
                  f"flight, stale write in the new owner's page after {found['stale_write_in_new_owners_page']}; "
                  f"{found['following_the_counterexample_event_order']} followed the unsafe counterexample's "
                  f"event order ({found['of_which_stale_write_observed']} with the stale write observed)")
    if native:
        for row in native:
            print(f"native {'agrees' if row['agree'] else 'DIFFERS'}: {row['native_policy']} / {row['invariant']}: "
                  f"model {'violated' if row['model_violated'] else 'holds'}, "
                  f"hardware {'violated' if row['native_observed_violation'] else 'held'} ({row['native_basis']})")
    version = tlc_version(structure["log"])
    summary = {"label": "[MODEL-CHECKED]", "tlc": version, "spec": str(SPEC.relative_to(ROOT)),
               "pages": PAGES, "max_generations": MAX_GEN, "configs": results, "native_comparison": native, "counterexample_correspondence": correspondence,
               "prediction_mismatches": len(mismatches)}
    if out:
        (out / "results.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(f"{len(results)} configurations, {len(mismatches)} differ from the predictions made before running TLC")
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
