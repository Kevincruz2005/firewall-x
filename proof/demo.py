"""Live demonstration: boot nine short native scenarios and narrate the evidence.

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
from proof import qnx_matrix, qnx_matrix_oracle as oracle, qnx_nic, qnx_rollback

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
    qnx_matrix.scenario("demo-5-supervisor-killed", [], "supervisor-death", "outstanding", 1,
                        kind="supervisor-death", injections=["die-after-submit"]),
    qnx_matrix.scenario("demo-6-supervisor-killed-guarded", [], "guarded", "outstanding", 1,
                        kind="supervisor-death-guarded", injections=["die-after-submit"]),
    qnx_matrix.scenario("demo-7-nic-unsafe-reuse", [], "negative-control", "posted", 2,
                        kind="nic", policy="unsafe"),
    qnx_matrix.scenario("demo-8-nic-firewall", [], "protected", "posted", 2, kind="nic"),
    qnx_matrix.scenario("demo-9-rollback", [], "rolled-back", "outstanding", 6,
                        kind="rollback", restart=qnx_rollback.LIMIT),
)
# Each emulator takes 1 GiB; six at a time fits a 16 GiB host.
PARALLEL = 6


def execute(entry, out, accel, artifacts):
    """Boot and judge one scene with the runner its device and judge belong to."""
    if entry["kind"] == "nic":
        return qnx_nic.execute(entry, out, accel, artifacts)
    if entry["kind"] == "rollback":
        return qnx_rollback.execute(entry, out, accel, artifacts)
    return qnx_matrix.execute(entry, out, accel, artifacts)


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


def status_lines(run):
    """The service's report through /dev/firewall-status, beside the host's own reading."""
    reports = [line for line in run.lines if line.startswith("FW_STATUS ")]
    held = run.checkpoints.get("held")
    if reports:
        say(f"  cat /dev/firewall-status: {reports[0][len('FW_STATUS '):]}")
    if held and held.get("pci"):
        say(f"  Host reads the device's command register: bus mastering "
            f"{'on' if held['pci']['bus_master'] else 'off'}.")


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
    status_lines(run)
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
    status_lines(run)
    say(verdict_line(verdict))


def supervisor_death(run_dir):
    run = oracle.Run(run_dir)
    dying, dead, after = (run.checkpoints.get(name) for name in
                          ("done-g1", "supervisor-dead", "supervisor-after"))
    if dead:
        context = dead["context"]
        mode = context.get("translation_type")
        say(f"  The supervisor is killed with a transfer "
            f"{'running' if dead.get('engine_running') else 'idle'}. Its SMMUMAN object goes with "
            f"it: VT-d translation {'on' if context.get('translation_enabled') else 'off'}, "
            f"device {'pass-through' if mode == oracle.PASS_THROUGH else 'translated'}.")
        if dead.get("pci"):
            say(f"  Host reads bus mastering: {'on' if dead['pci']['bus_master'] else 'off'}.")
    if dying and after:
        changed = after["data"][VICTIM] != dying["data"][VICTIM]
        say(f"  One second later, the dead supervisor's released buffer: "
            f"{'CHANGED, the transfer landed in memory nobody owns' if changed else 'unchanged'}.")
    return run


def scene_supervisor(run_dir, verdict):
    say("5. The supervisor itself is killed, with no guardian.")
    supervisor_death(run_dir)
    say(verdict_line(verdict))


def scene_guarded(run_dir, verdict):
    say("6. The same kill, with fw-qnx-guardian watching the supervisor from outside.")
    run = supervisor_death(run_dir)
    cleared = run.find(r"FW_GUARD cleared attempts=(\d+) attach_us=(\d+) write_us=(\d+) .*")
    if cleared:
        say(f"  Guardian: took the device from pci-server and cleared bus mastering "
            f"(its own log: {int(cleared[0][2]) / 1000:.1f} ms after it was notified).")
    say(verdict_line(verdict))


def frames(numbers):
    return ", ".join(f"#{n}" for n in numbers)


def scene_nic_unsafe(run_dir, verdict):
    measured = verdict["measurements"]
    say("7. A network card (QEMU's e1000), baseline (a). The driver posts a receive buffer and is")
    say("  killed; its pages are reused at once while the host keeps sending numbered frames.")
    for generation, overwrite in sorted(measured.get("overwrites", {}).items(),
                                        key=lambda item: int(item[0])):
        say(f"  g{generation} marked its pages; one second later page {overwrite['pages'][0]} "
            f"held frame {frames(overwrite['frames'])} from the wire.")
    say(f"  Reused pages overwritten: {measured.get('markers_overwritten')} of "
        f"{measured.get('trials')}.")
    say(verdict_line(verdict))


def scene_nic_firewall(run_dir, verdict):
    measured = verdict["measurements"]
    run = oracle.Run(run_dir)
    retired = run.find(r"FW retirement generation=1 policy=firewall outstanding=\d held=(\d+) "
                       r"revoked=(\d+) probes_refused=(\d+) reason=([a-z-]+)")
    say("8. The same crash on the network card under FIREWALL X.")
    if retired:
        held, revoked, probes, _ = retired[0]
        say(f"  Supervisor: revoked {revoked} of {held} pages, stopped the receiver, and saw the "
            f"card refused a read of {probes} of them before reuse.")
    say(f"  Reused pages overwritten: {measured.get('markers_overwritten')} of "
        f"{measured.get('trials')}. The next driver then received frame "
        f"#{measured.get('final_frame')} from the wire.")
    say(verdict_line(verdict))


def scene_rollback(run_dir, verdict):
    measured = verdict["measurements"]
    run = oracle.Run(run_dir)
    rolled = run.find(r"FW rollback generation=(\d+) failures=(\d+) driver=(\S+)")
    say("9. A faulty driver update, killed with DMA in flight each time it starts.")
    faulty = ", ".join(str(g) for g in measured.get("faulty_generations", []))
    say(f"  Generations {faulty} ran the update; VT-d "
        f"refused {measured.get('rejected_in_flight_writes')} late write(s).")
    if rolled:
        say(f"  The restart breaker opened at g{rolled[0][0]}; after that generation's verified "
            f"retirement the supervisor rolled back to {rolled[0][2]}.")
    good = measured.get("known_good_generations", [])
    matched = sum(1 for g in good
                  if (str(g), "1") in run.find(r"FW_DRV roundtrip generation=(\d+) matched=([01])"))
    say(f"  The known-good driver ran {len(good)} generations; round trips matched in {matched}.")
    say(verdict_line(verdict))


NARRATORS = (scene_unsafe, scene_firewall, scene_unenforced, scene_ineffective,
             scene_supervisor, scene_guarded, scene_nic_unsafe, scene_nic_firewall,
             scene_rollback)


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
    with concurrent.futures.ProcessPoolExecutor(max_workers=PARALLEL) as pool:
        verdicts = list(pool.map(execute, SCENES, [out] * len(SCENES),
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
