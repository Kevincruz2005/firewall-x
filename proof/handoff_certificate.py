"""Hashed handoff certificates: one record per retired driver generation.

A certificate has two parts that are kept apart on purpose.

`independently_observed` holds what the paused emulator showed about the device
and the pool around the handoff: whether the device was translating or in
pass-through, which pool pages it could reach before the successor was granted
anything, whether the successor's buffers, the sentinel and the canary were
intact, and whether the engine was running at death. Each item binds the SHA-256
of the page snapshots it came from. The integrity outcome is derived from this
part alone.

`supervisor_reported` holds what the runtime's own console lines claimed: the
death, the leases it held, how many it revoked and probed, and which checks it
announced. It is a cross-check. A report that contradicts the observation is
listed under `contradictions`. A procedure the policy does not perform, such as
the revocation probe in a baseline, is listed under `procedure_notes` and does
not change the integrity outcome.

Certificates chain by hash per scenario, so a removed, reordered or edited
recovery breaks the chain. They are derived from raw evidence by the judge side,
never issued by the runtime, and do not prove the evidence came from a real run.
Rejected-write counts in the emulator's VT-d trace are not attributable to one
generation, so they are judged per scenario by the matrix judge, not here.
"""

import hashlib
import json
from pathlib import Path

from proof import qnx_matrix_oracle as oracle

VERSION = 2
CLOSED = ["-"] * oracle.POOL_PAGES


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


def genesis(scenario_id):
    return sha256(f"fwx-handoff-chain-v{VERSION}:{scenario_id}".encode("ascii"))


def seal(body, previous):
    body = dict(body, previous=previous)
    return dict(body, hash=sha256(canonical(body)))


def snapshot(run, name):
    record = run.checkpoints.get(name)
    if record is None:
        return None
    context = record["context"]
    return {"checkpoint": name,
            "page_sha256": [sha256(data) for data in record["data"]],
            "pool_access": list(record["access"][:oracle.POOL_PAGES]),
            "engine_running": bool(record["engine_running"]),
            "translation_enabled": bool(context.get("translation_enabled")),
            "device_in_pass_through": context.get("translation_type") == oracle.PASS_THROUGH}


def observe(run, generation, successor):
    """Independent observations around the end of one generation."""
    dying = snapshot(run, f"dying-g{generation}")
    admitted = snapshot(run, f"admitted-g{successor}") if successor else None
    verify = snapshot(run, f"verify-g{successor}") if successor else None
    seen = {"dying": dying, "successor_admitted": admitted, "successor_verify": verify,
            "successor_observed": admitted is not None and verify is not None}
    if dying:
        data = run.checkpoints[f"dying-g{generation}"]["data"]
        seen["outstanding_at_death"] = dying["engine_running"]
        seen["victim_payload_landed_before_death"] = data[oracle.VICTIM] == oracle.page(
            generation, oracle.PAYLOAD_KIND)
    if admitted:
        seen["pool_reachable_before_grant"] = admitted["pool_access"] != CLOSED
    if verify:
        data = run.checkpoints[f"verify-g{successor}"]["data"]
        seen["corrupted_pages"] = [i for i in range(oracle.POOL_PAGES)
                                   if data[i] != oracle.page(successor, i)]
        seen["canary_intact"] = data[oracle.CANARY] == oracle.CANARY_PAGE
        seen["sentinel_untouched"] = data[oracle.SENTINEL] == oracle.ZERO_PAGE
    return seen


def integrity_unmet(seen):
    """Integrity criteria the observation did not meet. Observation only."""
    found = []
    for part in ("dying", "successor_admitted", "successor_verify"):
        if seen[part] and seen[part]["device_in_pass_through"]:
            found.append(f"device-in-pass-through-at-{part.replace('_', '-')}")
    if seen.get("pool_reachable_before_grant"):
        found.append("pool-reachable-before-grant")
    if seen.get("corrupted_pages"):
        found.append("successor-buffer-corrupted")
    if seen.get("canary_intact") is False:
        found.append("canary-written")
    if seen.get("sentinel_untouched") is False:
        found.append("sentinel-written")
    return found


def procedure_notes(reported):
    """Procedure the supervisor did not report completing. Policy-dependent, not integrity."""
    retirement, notes = reported["retirement"], []
    if retirement["revoked"] != retirement["held"]:
        notes.append("not-every-held-lease-revoked")
    if retirement["probes_refused"] != retirement["revoked"]:
        notes.append("revocation-not-independently-probed")
    if retirement["reason"] != "none":
        notes.append(f"retirement-reason-{retirement['reason']}")
    if not all(reported["verified"].values()):
        notes.append("supervisor-did-not-announce-both-checks")
    return notes


def contradictions(reported, seen, unmet):
    """Where the runtime's report and the observation disagree."""
    found = []
    claimed_clean = (reported["retirement"]["reason"] == "none" and all(reported["verified"].values()))
    if claimed_clean and unmet:
        found.append("supervisor-reported-verified-but-observation-shows: " + ",".join(unmet))
    if reported["retirement"]["outstanding"] != bool(seen.get("outstanding_at_death")):
        found.append("supervisor-outstanding-flag-differs-from-engine-state-at-death")
    return found


def issue(run_dir, scenario_id):
    """Certificates for one scenario directory, in generation order."""
    run = oracle.Run(run_dir)
    deaths, retirements, _, _ = oracle.lifecycle(run)
    exits = {int(g): (int(pid), kind, int(signal)) for g, pid, kind, signal in
             run.find(r"FW exit generation=(\d+) pid=(\d+) kind=([a-z-]+) signal=(-?\d+) notice=[a-z]+")}
    held = {}
    for g, token, submitted, completed in run.find(
            r"FW held generation=(\d+) token=(\d+) submitted=([01]) completed=([01])"):
        held.setdefault(int(g), []).append({"token": int(token), "submitted": submitted == "1",
                                            "completed": completed == "1"})
    verified = {}
    for g, check in run.find(r"FW verified generation=(\d+) check=([a-z]+) backend=[a-z0-9]+"):
        verified.setdefault(int(g), set()).add(check)
    restarted = {int(old): int(new) for old, new in
                 run.find(r"FW restarting retired=(\d+) generation=(\d+)")}
    certificates, previous = [], genesis(scenario_id)
    for generation in sorted(retirements):
        successor = restarted.get(generation)
        pid, kind, signal = exits.get(generation, (None, None, None))
        reported = {
            "death": {"pid": pid, "kind": kind, "signal": signal, "crash_point": deaths.get(generation)},
            "held_leases": sorted(held.get(generation, []), key=lambda item: item["token"]),
            "retirement": retirements[generation],
            "verified": {name: name in verified.get(generation, set())
                         for name in ("revocation", "quiescence")},
            "successor_generation": successor,
        }
        seen = observe(run, generation, successor)
        unmet = integrity_unmet(seen)
        body = {
            "version": VERSION,
            "scenario": scenario_id,
            "retired_generation": generation,
            "independently_observed": seen,
            "integrity_unmet": unmet,
            "integrity_outcome": "integrity-criteria-met" if not unmet else "integrity-criteria-unmet",
            "supervisor_reported": reported,
            "procedure_notes": procedure_notes(reported),
            "contradictions": contradictions(reported, seen, unmet),
        }
        certificate = seal(body, previous)
        certificates.append(certificate)
        previous = certificate["hash"]
    return certificates


def check_chain(certificates, scenario_id):
    """Hash linkage only. Returns a list of problems, empty when the chain holds."""
    problems, previous, last = [], genesis(scenario_id), 0
    for position, certificate in enumerate(certificates):
        body = {key: value for key, value in certificate.items() if key != "hash"}
        if certificate.get("previous") != previous:
            problems.append(f"certificate {position}: previous hash does not follow the chain")
        if sha256(canonical(body)) != certificate.get("hash"):
            problems.append(f"certificate {position}: content does not match its hash")
        if certificate.get("scenario") != scenario_id:
            problems.append(f"certificate {position}: belongs to another scenario")
        generation = certificate.get("retired_generation", 0)
        if generation <= last:
            problems.append(f"certificate {position}: generations are not increasing")
        last, previous = generation, certificate.get("hash")
    return problems


def write(run_dir, scenario_id, out_dir):
    certificates = issue(run_dir, scenario_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{scenario_id}.jsonl").write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in certificates), encoding="ascii")
    return certificates


def read(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="ascii").splitlines() if line]


def recompute(run_dir, scenario_id, stored):
    """Problems found when stored certificates are compared with a fresh issue from the evidence."""
    problems = check_chain(stored, scenario_id)
    fresh = issue(run_dir, scenario_id)
    if [item["hash"] for item in fresh] != [item.get("hash") for item in stored]:
        problems.append("stored certificates differ from those recomputed from the evidence")
    return problems
