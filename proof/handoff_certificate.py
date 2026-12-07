"""Hashed handoff certificates: one record per retired driver generation.

A certificate states what the recorded evidence of a run shows about one
recovery: how the old generation ended, what the supervisor reported it held
and retired, and what the paused emulator showed about the device and the pool
around the handoff. Each certificate binds the SHA-256 of every page snapshot
it relied on and the hash of the previous certificate, so a missing, reordered
or edited recovery breaks the chain.

A baseline policy that skips a check meets fewer criteria by design. The
certificate records that as a fact and does not rename it.

Certificates are derived from raw evidence by the independent judge code, never
from the runtime's own decision. They do not prove the evidence came from a real
run, and a chain check alone does not read the evidence: recompute() does.
"""

import hashlib
import json
from pathlib import Path

from proof import qnx_matrix_oracle as oracle

VERSION = 1


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


def genesis(scenario_id):
    return sha256(f"fwx-handoff-chain-v{VERSION}:{scenario_id}".encode("ascii"))


def seal(body, previous):
    body = dict(body, previous=previous)
    return dict(body, hash=sha256(canonical(body)))


def checkpoint_digest(run, name):
    record = run.checkpoints.get(name)
    if record is None:
        return None
    return {"checkpoint": name,
            "page_sha256": [sha256(data) for data in record["data"]],
            "device_access": list(record["access"]),
            "engine_running": bool(record["engine_running"]),
            "translation_enabled": bool(record["context"].get("translation_enabled")),
            "translation_type": record["context"].get("translation_type")}


def unmet(entry, held, retirement, observed):
    """Criteria of a clean handoff that this recovery did not meet. Stated as facts, per policy."""
    found = []
    if retirement["held"] != len(held):
        found.append("retirement-count-differs-from-held-leases")
    if retirement["revoked"] != retirement["held"]:
        found.append("not-every-held-lease-revoked")
    if retirement["probes_refused"] != retirement["revoked"]:
        found.append("revocation-not-independently-probed")
    if retirement["reason"] != "none":
        found.append(f"retirement-reason-{retirement['reason']}")
    if not entry["verified"]["revocation"] or not entry["verified"]["quiescence"]:
        found.append("supervisor-did-not-report-both-checks")
    if observed["corrupted_pages"]:
        found.append("successor-buffer-corrupted")
    grant = observed.get("successor_admitted")
    if grant and any(mode != "-" for mode in grant["device_access"][:oracle.POOL_PAGES]):
        found.append("pool-reachable-before-grant")
    return found


def issue(run_dir, scenario_id):
    """Certificates for one scenario directory, in generation order."""
    run = oracle.Run(run_dir)
    deaths, retirements, _, _ = oracle.lifecycle(run)
    exits = {int(g): (pid, kind, signal) for g, pid, kind, signal in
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
    certificates = []
    previous = genesis(scenario_id)
    for generation in sorted(retirements):
        retirement = retirements[generation]
        successor = restarted.get(generation)
        observed = {"dying": checkpoint_digest(run, f"dying-g{generation}"),
                    "successor_admitted": None, "successor_verify": None, "corrupted_pages": []}
        if successor is not None:
            observed["successor_admitted"] = checkpoint_digest(run, f"admitted-g{successor}")
            observed["successor_verify"] = checkpoint_digest(run, f"verify-g{successor}")
            verify = run.checkpoints.get(f"verify-g{successor}")
            if verify:
                observed["corrupted_pages"] = [
                    i for i in range(oracle.POOL_PAGES)
                    if verify["data"][i] != oracle.page(successor, i)]
        pid, kind, signal = exits.get(generation, (None, None, None))
        body = {
            "version": VERSION,
            "scenario": scenario_id,
            "retired_generation": generation,
            "successor_generation": successor,
            "death": {"pid": None if pid is None else int(pid), "kind": kind, "signal": None if signal is None else int(signal),
                      "crash_point": deaths.get(generation)},
            "held_leases": sorted(held.get(generation, []), key=lambda item: item["token"]),
            "retirement": retirement,
            "verified": {name: name in verified.get(generation, set())
                         for name in ("revocation", "quiescence")},
            "observed": observed,
        }
        body["unmet"] = unmet(body, body["held_leases"], retirement, observed)
        body["outcome"] = "all-criteria-met" if not body["unmet"] else "criteria-unmet"
        certificate = seal(body, previous)
        certificates.append(certificate)
        previous = certificate["hash"]
    return certificates


def check_chain(certificates, scenario_id):
    """Hash linkage only. Returns a list of problems, empty when the chain holds."""
    problems = []
    previous = genesis(scenario_id)
    last = 0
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
        last = generation
        previous = certificate.get("hash")
    return problems


def write(run_dir, scenario_id, out_dir):
    certificates = issue(run_dir, scenario_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{scenario_id}.jsonl"
    path.write_text("".join(json.dumps(item, sort_keys=True) + "\n" for item in certificates),
                    encoding="ascii")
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
