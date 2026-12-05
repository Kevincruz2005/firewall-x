"""Live demonstration: boot four short native scenarios and narrate the evidence.

    source ~/qnx800/qnxsdp-env.sh
    make demo

Every statement printed comes from the judged run: page contents and device
permissions read from the paused emulator, rejected accesses from the
emulator's VT-d trace, and process lifecycle from the guest console. A scenario
whose judge fails is reported as failed and the command exits non-zero.
"""

import argparse
import concurrent.futures
import json
import os
import sys
import tempfile
from pathlib import Path

from dashboard.timeline import timeline
from proof import qnx_matrix, qnx_matrix_oracle as oracle

ROOT = Path(__file__).resolve().parent.parent
VICTIM = oracle.VICTIM

SCENES = (
    qnx_matrix.scenario("demo-1-unsafe-reuse", [], "negative-control", "outstanding", 1,
                        policy="unsafe"),
    qnx_matrix.scenario("demo-2-firewall", [], "protected", "outstanding", 1),
    qnx_matrix.scenario("demo-3-unenforced-iommu", [], "attestation-refused", "outstanding", 1,
                        kind="hold", injections=["attach-first"]),
    qnx_matrix.scenario("demo-4-revocation-not-effective", [], "failed-safe", "outstanding", 1,
                        kind="hold", injections=["revoke-ineffective"],
                        reason="revocation-not-effective"),
)


def say(text=""):
    print(text, flush=True)


def row(view, name):
    return next((item for item in view["rows"] if item["checkpoint"] == name), None)


def buffer(view, name):
    found = row(view, name)
    if found is None:
        return "not observed"
    page = found["pages"][VICTIM]
    stale = " <- STALE, written by the dead driver" if page["stale"] else ""
    return f"{page['content']} (device access {page['access']}){stale}"


def pending(view, name):
    found = row(view, name)
    return "not observed" if found is None else "running" if found["transfer_pending"] else "idle"


def verdict_line(verdict):
    failed = [check["name"] for check in verdict["checks"] if not check["passed"]]
    if verdict["passed"]:
        return f"  Judge: PASSED, {len(verdict['checks'])} independent checks."
    return f"  Judge: FAILED: {', '.join(failed)}"


def scene_unsafe(run_dir, verdict):
    view = timeline(run_dir)
    say("1. Negative control, baseline (a): reuse buffers as soon as the driver dies.")
    say(f"  Driver g1 is killed with its transfer {pending(view, 'dying-g1')}.")
    say(f"  g2 writes its own data into the reused buffer: {buffer(view, 'marked-g2')}.")
    say(f"  Moments later, the same buffer holds: {buffer(view, 'verify-g2')}.")
    say(verdict_line(verdict))


def scene_firewall(run_dir, verdict):
    view = timeline(run_dir)
    run = oracle.Run(run_dir)
    retired = run.find(r"FW retirement generation=1 policy=firewall outstanding=(\d) held=(\d+) "
                       r"revoked=(\d+) probes_refused=(\d+) reason=([a-z-]+)")
    say("2. The same crash under FIREWALL X.")
    say(f"  Driver g1 is killed with its transfer {pending(view, 'dying-g1')}; "
        f"buffer 2 is {buffer(view, 'dying-g1')}.")
    if retired:
        outstanding, held, revoked, probes, reason = retired[0]
        tail = "" if reason == "none" else f" Retirement stopped: {reason}."
        say(f"  Supervisor: quarantined {held} leases, revoked {revoked}, saw the device refused "
            f"on {probes} of them, then saw the engine stop before reclaiming.{tail}")
    say(f"  VT-d trace: {run.fault_count(VICTIM, True)} write(s) to buffer 2 rejected by the IOMMU.")
    say(f"  Before g2 holds any lease the device can reach: "
        f"{' '.join(row(view, 'admitted-g2')['pages'][i]['access'] for i in range(3))} "
        f"(- means no mapping)." if row(view, 'admitted-g2') else "  admitted-g2 not observed.")
    say(f"  After reuse, buffer 2 holds: {buffer(view, 'verify-g2')}.")
    matched = run.find(r"FW_DRV roundtrip generation=2 matched=(\d)")
    say(f"  Replacement driver g2 round trip through the device: "
        f"{'data matched' if matched == [('1',)] else 'NOT matched'}.")
    say(verdict_line(verdict))


def scene_unenforced(run_dir, verdict):
    run = oracle.Run(run_dir)
    held = run.checkpoints.get("held")
    say("3. A silent IOMMU failure: the device attached before its first mapping (real defect).")
    if held:
        mode = held["context"].get("translation_type")
        say(f"  VT-d context entry read from the paused machine: translation type {mode} "
            f"({'pass-through, device unrestricted' if mode == oracle.PASS_THROUGH else 'translated'}).")
    attested = run.find(r"FW attestation unmapped_read=([A-Za-z_]+) unmapped_write=([a-z_]+)")
    if attested:
        say(f"  Attestation probe: unmapped read {attested[0][0]}.")
    spawned = run.find(r"FW spawn generation=(\d+) pid=\d+")
    say(f"  Drivers admitted: {len(spawned)}. The supervisor holds in FAILED_SAFE instead.")
    say(verdict_line(verdict))


def scene_ineffective(run_dir, verdict):
    run = oracle.Run(run_dir)
    retired = run.find(r"FW retirement generation=1 policy=firewall outstanding=\d held=(\d+) "
                       r"revoked=(\d+) probes_refused=(\d+) reason=([a-z-]+)")
    held = run.find(r"FW failed_safe generation=1 held=(\d+) reason=([a-z-]+)")
    say("4. A revocation that reports success but removes nothing (synthetic injection).")
    if retired:
        _, revoked, probes, reason = retired[0]
        say(f"  Revoke calls returned success for {revoked} leases; the device was refused on "
            f"{probes} of them, so verification failed ({reason}).")
    if held:
        say(f"  FAILED_SAFE with {held[0][0]} leases retained; no replacement was started.")
    say(verdict_line(verdict))


NARRATORS = (scene_unsafe, scene_firewall, scene_unenforced, scene_ineffective)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="kvm")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "build/qnx")
    arguments = parser.parse_args()
    os.umask(0o077)
    logs = ROOT / "evidence/raw-local"
    logs.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix="qnx-demo.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    (out / "environment.json").write_text(
        json.dumps(qnx_matrix.environment_record(arguments.accel, artifacts, "demo"),
                              indent=1) + "\n", encoding="ascii")
    say("FIREWALL X: the driver died, the device didn't.")
    say(f"QNX 8.0 on QEMU q35 with emulated Intel VT-d ({arguments.accel}). "
        f"Booting {len(SCENES)} scenarios; evidence in {out}")
    say()
    with concurrent.futures.ProcessPoolExecutor(max_workers=len(SCENES)) as pool:
        verdicts = list(pool.map(qnx_matrix.execute, SCENES, [out] * len(SCENES),
                                 [arguments.accel] * len(SCENES), [artifacts] * len(SCENES)))
    for scene, narrate, verdict in zip(SCENES, NARRATORS, verdicts):
        try:
            narrate(out / scene["id"], verdict)
        except (OSError, ValueError, KeyError, IndexError) as error:
            say(f"  Evidence incomplete: {type(error).__name__}: {error}")
            verdict["passed"] = False
        say()
    failed = [scene["id"] for scene, verdict in zip(SCENES, verdicts) if not verdict["passed"]]
    say("Labels: [NATIVE-HW-EMULATED]. Emulated hardware, not a physical machine.")
    say(f"Demo {'FAILED: ' + ', '.join(failed) if failed else 'complete: every scene judged as expected'}.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
