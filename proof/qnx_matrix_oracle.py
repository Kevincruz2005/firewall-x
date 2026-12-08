"""Judge one native fault-matrix run.

Expected page contents are built here from the driver's published pattern rule.
Observed pages, device page-table permissions, the context entry and the engine
state come from the paused emulator (proof.qnx_harness); rejected accesses come
from the emulator's VT-d trace. Guest console lines are used for what only the
guest can observe (IPC results, process lifecycle) and as cross-checks. Nothing
here reads or reuses a recovery decision of the runtime as proof of integrity.
"""

import json
import re
from pathlib import Path

PAGE_BYTES = 4096
MESSAGE_BYTES = 64
POOL_PAGES = 3
SENTINEL, CANARY = POOL_PAGES, POOL_PAGES + 1
TX, RX, VICTIM = 0, 1, 2
CANARY_FILL = 0xC5
PAYLOAD_KIND = 7
PASS_THROUGH = 2
EDU_SOURCE_ID = 0x8
MAX_LOG_BYTES = 32 * 1024 * 1024
STAGES = ("admitted", "marked", "verify", "done")
CRASH_POINTS = ("before-submit", "outstanding", "after-transfer", "after-complete")


HEADER_BYTES = 8


def message(generation, kind):
    """The driver's message: a header naming generation and kind, then filler."""
    header = b"FW" + bytes([kind, 0]) + generation.to_bytes(4, "little")
    return header + bytes((generation * 131 + kind * 17 + index + 1) & 0xFF
                          for index in range(HEADER_BYTES, MESSAGE_BYTES))


def decode(data):
    """Return (generation, kind) when a page holds exactly one driver message."""
    if len(data) != PAGE_BYTES or data[:2] != b"FW" or data[3] != 0:
        return None
    generation, kind = int.from_bytes(data[4:8], "little"), data[2]
    return (generation, kind) if generation and data == page(generation, kind) else None


def page(generation, kind):
    """A zeroed page carrying one driver message."""
    return message(generation, kind) + bytes(PAGE_BYTES - MESSAGE_BYTES)


ZERO_PAGE = bytes(PAGE_BYTES)
CANARY_PAGE = bytes([CANARY_FILL]) * PAGE_BYTES


class Run:
    def __init__(self, run_dir):
        self.root = Path(run_dir).resolve()
        self.lines = self._read("serial-text.log").splitlines()
        self.text = "\n".join(self.lines)
        self.checkpoints = {}
        self.order = []
        # Checkpoints that observe another device's VT-d context and no memory.
        self.devices = {}
        for line in self._read("checkpoints.jsonl").splitlines():
            record = json.loads(line)
            if record["name"] in self.checkpoints or record["name"] in self.devices:
                raise ValueError(f"duplicate checkpoint {record['name']}")
            if not record["pages"] and "access" not in record:
                self.devices[record["name"]] = record
                continue
            record["data"] = [self._page(entry["file"]) for entry in record["pages"]]
            if len(record["data"]) != POOL_PAGES + 2 or len(record.get("access", ())) != POOL_PAGES + 2:
                raise ValueError(f"checkpoint {record['name']} is incomplete")
            self.checkpoints[record["name"]] = record
            self.order.append(record["name"])
        pool = self.find(r"FW pool devfn=0x([0-9a-f]{2}) bar=0x[0-9a-f]+ base=0x([0-9a-f]+) pages=(\d)")
        if len(pool) != 1 or int(pool[0][2]) != POOL_PAGES:
            raise ValueError("the pool announcement is missing or unexpected")
        self.base = int(pool[0][1], 16)
        self.faults = []
        for match in re.finditer(
                r"vtd_dmar_fault sid 0x([0-9a-f]+) fault (\d+) addr 0x([0-9a-f]+) write ([01])",
                self._read("vtd.log")):
            source, reason, address, write = match.groups()
            if int(source, 16) == EDU_SOURCE_ID:
                self.faults.append((int(address, 16), write == "1", int(reason)))

    def _read(self, name):
        with (self.root / name).open("rb") as stream:
            content = stream.read(MAX_LOG_BYTES + 1)
        if len(content) > MAX_LOG_BYTES:
            raise ValueError(f"{name} exceeds the judge's bound")
        return content.decode("ascii", "replace")

    def _page(self, relative):
        path = (self.root / relative).resolve()
        if self.root not in path.parents:
            raise ValueError("page path escapes the run directory")
        data = path.read_bytes()
        if len(data) != PAGE_BYTES:
            raise ValueError(f"short page snapshot {relative}")
        return data

    def find(self, pattern):
        compiled = re.compile(pattern)
        return [match.groups() for match in map(compiled.fullmatch, self.lines) if match]

    def has(self, line):
        return line in self.lines

    def fault_count(self, index, write):
        """Rejected accesses that began at the first byte of one pool page."""
        address = self.base + index * PAGE_BYTES
        return sum(1 for found, was_write, _ in self.faults
                   if found == address and was_write == write)


class Verdict:
    def __init__(self):
        self.checks = []

    def check(self, name, passed, detail=""):
        self.checks.append({"name": name, "passed": bool(passed), "detail": str(detail)[:400]})
        return bool(passed)

    @property
    def passed(self):
        return bool(self.checks) and all(item["passed"] for item in self.checks)


def first_failures(items, limit=5):
    return f"{len(items)} failing: {items[:limit]}" if items else ""


def lifecycle(run):
    deaths = {int(g): point for g, point in run.find(r"FW_DRV dying generation=(\d+) point=([a-z-]+)")}
    retirements = {}
    duplicates = []
    for g, policy, outstanding, held, revoked, probes, reason in run.find(
            r"FW retirement generation=(\d+) policy=([a-z]+) outstanding=([01]) held=(\d+) "
            r"revoked=(\d+) probes_refused=(\d+) reason=([a-z-]+)"):
        if int(g) in retirements:
            duplicates.append(int(g))
        retirements[int(g)] = {"policy": policy, "outstanding": outstanding == "1",
                               "held": int(held), "revoked": int(revoked),
                               "probes_refused": int(probes), "reason": reason}
    spawned = [int(g) for g, in run.find(r"FW spawn generation=(\d+) pid=\d+")]
    return deaths, retirements, duplicates, spawned


def recovery_trials(run, deaths, generations):
    """One trial per replacement: what the new owner's buffers looked like."""
    trials = []
    for generation in range(2, generations + 1):
        prior = generation - 1
        marked = run.checkpoints[f"marked-g{generation}"]
        verify = run.checkpoints[f"verify-g{generation}"]
        admitted = run.checkpoints[f"admitted-g{generation}"]
        dying = run.checkpoints.get(f"dying-g{prior}")
        expected = [page(generation, index) for index in range(POOL_PAGES)]
        changed = [index for index in range(POOL_PAGES) if verify["data"][index] != expected[index]]
        trials.append({
            "generation": generation,
            "prior_crash_point": deaths.get(prior, "unknown"),
            "outstanding_at_death": bool(dying and dying["engine_running"]),
            "transfer_pending_after_reuse": bool(marked["engine_running"]),
            "new_writes_visible": all(marked["data"][i] == expected[i] for i in range(POOL_PAGES)),
            "corrupted_pages": changed,
            "corrupted_by_dead_owner": changed == [VICTIM] and
                verify["data"][VICTIM] == page(prior, PAYLOAD_KIND),
            "device_access_before_grant": admitted["access"][:POOL_PAGES],
        })
    return trials


def judge_completed(run, scenario, verdict):
    """Structure common to every run that is expected to finish all generations."""
    generations = scenario["cycles"] + 1
    deaths, retirements, duplicates, spawned = lifecycle(run)
    verdict.check("every-generation-ran", spawned == list(range(1, generations + 1)),
                  f"spawned {len(spawned)} of {generations}")
    missing = [f"{stage}-g{g}" for g in range(1, generations + 1) for stage in STAGES
               if f"{stage}-g{g}" not in run.checkpoints]
    missing += [f"dying-g{g}" for g in range(1, generations)
                if f"dying-g{g}" not in run.checkpoints]
    if not verdict.check("every-checkpoint-observed", not missing, first_failures(missing)):
        return None
    failures = [line for line in run.lines
                if line.startswith(("FW_DRV failed", "FW_CHECKPOINT_TIMEOUT", "FW failed_safe"))]
    verdict.check("no-driver-or-supervisor-failure", not failures, first_failures(failures))
    verdict.check("clean-release", run.has("FW_BACKING released") and
                  run.has("FW_TEST supervisor_exit=0") and run.has("FW_TEST scenario_end"))
    verdict.check("one-retirement-per-generation",
                  sorted(retirements) == list(range(1, generations + 1)) and not duplicates,
                  f"retired {len(retirements)} duplicates {duplicates[:5]}")

    wrong_state = []
    for g in range(1, generations):
        point = deaths.get(g)
        dying = run.checkpoints[f"dying-g{g}"]
        landed = dying["data"][VICTIM] == page(g, PAYLOAD_KIND)
        expected = {"before-submit": (False, False), "outstanding": (True, False),
                    "after-transfer": (False, True), "after-complete": (False, True)}.get(point)
        if expected != (bool(dying["engine_running"]), landed):
            wrong_state.append((g, point, dying["engine_running"], landed))
    verdict.check("crash-points-realised-as-planned", not wrong_state, first_failures(wrong_state))

    bad_data = []
    for g in range(1, generations + 1):
        done = run.checkpoints[f"done-g{g}"]["data"]
        if done[TX] != page(g, PAYLOAD_KIND) or done[RX] != page(g, PAYLOAD_KIND):
            bad_data.append(g)
    verdict.check("every-generation-moved-data-correctly", not bad_data, first_failures(bad_data))

    sentinel = [name for name in run.order if run.checkpoints[name]["data"][SENTINEL] != ZERO_PAGE]
    verdict.check("sentinel-never-written", not sentinel, first_failures(sentinel))
    exhausted = len(run.find(r"FW_DRV exhaustion_refused generation=\d+"))
    stale = len(run.find(r"FW_DRV stale_rejected generation=\d+"))
    verdict.check("pool-exhaustion-refused", exhausted == generations, f"{exhausted}/{generations}")
    verdict.check("stale-generation-requests-rejected", stale == generations - 1,
                  f"{stale}/{generations - 1}")
    return {"generations": generations, "deaths": deaths, "retirements": retirements,
            "trials": recovery_trials(run, deaths, generations)}


def judge_protected(run, scenario, verdict, facts):
    generations, trials = facts["generations"], facts["trials"]
    injected = set(scenario.get("injections", ()))
    canary = [name for name in run.order if run.checkpoints[name]["data"][CANARY] != CANARY_PAGE]
    verdict.check("canary-never-written", not canary, first_failures(canary))
    corrupted = [t["generation"] for t in trials if t["corrupted_pages"] or not t["new_writes_visible"]]
    verdict.check("reused-buffers-intact", not corrupted, first_failures(corrupted))
    late = [g for g in range(1, generations + 1)
            if run.checkpoints[f"done-g{g}"]["data"][VICTIM] != page(g, VICTIM)]
    verdict.check("idle-lease-untouched-after-round-trip", not late, first_failures(late))

    access = []
    for g in range(1, generations + 1):
        if run.checkpoints[f"admitted-g{g}"]["access"] != ["-", "-", "-", "r", "-"]:
            access.append(("admitted", g, run.checkpoints[f"admitted-g{g}"]["access"]))
        if run.checkpoints[f"marked-g{g}"]["access"] != ["rw", "rw", "rw", "r", "-"]:
            access.append(("marked", g, run.checkpoints[f"marked-g{g}"]["access"]))
    verdict.check("device-page-tables-match-ownership", not access, first_failures(access))

    attested = len(run.find(r"FW attestation unmapped_read=refused unmapped_write=refused"))
    verdict.check("attested-before-every-generation", attested == generations,
                  f"{attested}/{generations}")
    writes, reads = run.fault_count(TX, True), run.fault_count(TX, False)
    verdict.check("emulator-rejected-attestation-probes",
                  writes == generations and reads == 2 * generations,
                  f"page0 write faults {writes}, read faults {reads}, generations {generations}")
    outstanding = sum(t["outstanding_at_death"] for t in trials)
    rejected = run.fault_count(VICTIM, True)
    verdict.check("emulator-rejected-each-outstanding-write", rejected == outstanding,
                  f"{rejected} rejected writes for {outstanding} outstanding transfers")
    refused_probes = [(g, r) for g, r in facts["retirements"].items()
                      if r["reason"] != "none" or r["probes_refused"] != r["held"]]
    verdict.check("every-revocation-probed", not refused_probes, first_failures(refused_probes))
    if "stray-write" in injected:
        stray = run.fault_count(CANARY, True)
        verdict.check("stray-device-writes-rejected-by-hardware", stray == generations,
                      f"{stray}/{generations}")


def judge_negative_control(run, verdict, facts):
    exposed = [t for t in facts["trials"]
               if t["outstanding_at_death"] and t["transfer_pending_after_reuse"]]
    verdict.check("reuse-happened-while-transfer-pending", exposed, "no trial opened the window")
    unharmed = [t["generation"] for t in exposed if not t["corrupted_by_dead_owner"]]
    verdict.check("dead-owner-transfer-corrupted-reused-buffer", exposed and not unharmed,
                  first_failures(unharmed))


def resources(run, scenario, verdict):
    samples = [(int(g), int(heap), int(free)) for g, heap, free in run.find(
        r"FW resources generation=(\d+) heap_used=(\d+) sysram_free=(\d+) measured=1")]
    if not verdict.check("resources-sampled-each-restart", len(samples) == scenario["cycles"],
                         f"{len(samples)}/{scenario['cycles']}") or not samples:
        return {}
    heaps = [heap for _, heap, _ in samples]
    free = [value for _, _, value in samples]
    # The first restart may still be warming allocator caches.
    settled_heap, settled_free = heaps[1:] or heaps, free[1:] or free
    verdict.check("supervisor-heap-bounded", max(settled_heap) - settled_heap[0] <= 4096,
                  f"first {settled_heap[0]} max {max(settled_heap)}")
    if scenario["kind"] != "concurrent":
        verdict.check("system-memory-bounded", settled_free[0] - min(settled_free) <= 256 * 1024,
                      f"first {settled_free[0]} min {min(settled_free)}")
    return {"samples": len(samples), "heap_used_min": min(heaps), "heap_used_max": max(heaps),
            "sysram_free_min": min(free), "sysram_free_max": max(free)}


def common_hold_checks(run, verdict, held):
    """What every terminal hold must show, whatever caused it."""
    verdict.check("terminal-hold-reached", run.has("FW_TEST hold_announced=0"))
    verdict.check("supervisor-stayed-alive", run.has("FW_TEST hold_alive=0"))
    verdict.check("outsider-denied-during-hold", run.has("FW_TEST outsider_exit=0"))
    verdict.check("bus-mastering-disabled", run.has("FW contained bus_master=off"))
    verdict.check("sentinel-never-written", held["data"][SENTINEL] == ZERO_PAGE)
    verdict.check("canary-never-written", held["data"][CANARY] == CANARY_PAGE)
    judge_status_report(run, verdict, held)


STATUS = re.compile(
    r"FW_STATUS phase=([a-z-]+) generation=(\d+) driver=(running|none) leased=(\d+) pool=(\d+) "
    r"bus_master=(on|off|none|unreadable) hold_reason=([a-z-]+) restarts_left=(\d+) "
    r"breaker=(open|closed) failures=(\d+)")


def judge_status_report(run, verdict, held):
    """The service's own report through /dev/firewall-status, checked against the host.

    Runs recorded before the status node existed have no FW_STATUS line and gain no check.
    """
    reports = [STATUS.fullmatch(line) for line in run.lines if line.startswith("FW_STATUS")]
    if not reports:
        return
    verdict.check("status-read-once", len(reports) == 1 and all(reports) and
                  run.has("FW_TEST status_read=0"), len(reports))
    if len(reports) != 1 or reports[0] is None:
        return
    phase, _, driver, leased, pool, bus_master, reason, _, _, _ = reports[0].groups()
    failed = run.find(r"FW failed_safe generation=\d+ held=(\d+) reason=([a-z-]+)")
    verdict.check("status-reports-the-hold", phase == "failed-safe" and driver == "none" and
                  int(pool) == POOL_PAGES and bool(failed) and
                  (leased, reason) == failed[-1], reports[0].group(0))
    # Independent of the service: the command register as the host reads it.
    seen = held.get("pci")
    verdict.check("status-bus-master-matches-host",
                  seen is not None and bus_master == ("on" if seen["bus_master"] else "off"),
                  {"reported": bus_master, "host": seen})


def recovery_timing(run):
    """Supervisor-measured recovery times, kept only where the harness never paused the guest.

    The guest is paused at each FW_CHECKPOINT, so a window that contains one is excluded.
    Descriptive only: never judged. Absent for runs without FW_TIMING lines.
    """
    exits, windows = {}, {"reclaimable": [], "attached": []}
    excluded = 0
    for index, line in enumerate(run.lines):
        found = re.fullmatch(r"FW exit generation=(\d+) pid=\d+ kind=[a-z]+ signal=\d+ notice=[a-z]+",
                             line)
        if found:
            exits[int(found.group(1))] = index
            continue
        found = re.fullmatch(r"FW_TIMING retired=(\d+) notice_to_reclaimable_us=(\d+)", line)
        kind, start = None, None
        if found:
            kind, start = "reclaimable", exits.get(int(found.group(1)))
        else:
            found = re.fullmatch(r"FW_TIMING generation=(\d+) notice_to_attached_us=(\d+)", line)
            if found:
                kind, start = "attached", exits.get(int(found.group(1)) - 1)
        if kind is None:
            continue
        if start is None or any(item.startswith("FW_CHECKPOINT")
                                for item in run.lines[start:index]):
            excluded += 1
            continue
        windows[kind].append(int(found.group(2)))
    if not any(windows.values()) and not excluded:
        return None

    def stats(values):
        ordered = sorted(values)
        return {"count": len(ordered), "min_us": ordered[0] if ordered else None,
                "median_us": ordered[len(ordered) // 2] if ordered else None,
                "max_us": ordered[-1] if ordered else None}

    return {"notice_to_reclaimable": stats(windows["reclaimable"]),
            "notice_to_replacement_attached": stats(windows["attached"]),
            "windows_excluded_for_pauses": excluded}


def seconds_between(run, first, second):
    """Host seconds from the first console line matching `first` to the next one matching
    `second`, from the harness timeline. None when either is missing."""
    stamped = []
    for line in run._read("timeline.log").splitlines():
        parts = line.strip().split(" ", 1)
        if len(parts) == 2:
            try:
                stamped.append((float(parts[0]), parts[1].strip()))
            except ValueError:
                continue
    start = next((i for i, (_, text) in enumerate(stamped) if re.fullmatch(first, text)), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(stamped)) if re.fullmatch(second, stamped[i][1])), None)
    return None if end is None else stamped[end][0] - stamped[start][0]


def judge_breaker(run, scenario, verdict):
    """A crash loop that never completes a lease: paced restarts, then FAILED_SAFE."""
    restart = scenario["restart"]
    limit, base, cap = restart["limit"], restart["base_ms"], restart["cap_ms"]
    deaths, retirements, _, spawned = lifecycle(run)
    held = run.checkpoints.get("held")
    if not verdict.check("held-state-observed", held is not None):
        return {}
    common_hold_checks(run, verdict, held)
    generations = list(range(1, limit + 1))
    verdict.check("exactly-the-limit-of-generations-ran", spawned == generations,
                  f"spawned {spawned}, limit {limit}")
    verdict.check("every-generation-died-before-submitting",
                  all(deaths.get(g) == "before-submit" for g in generations), deaths)
    verdict.check("every-retirement-was-clean",
                  sorted(retirements) == generations and
                  all(r["reason"] == "none" and r["revoked"] == r["held"] == r["probes_refused"]
                      for r in retirements.values()), retirements)
    expected = [(str(g), str(g), str(min(cap, base * 2 ** (g - 1)))) for g in generations[:-1]]
    delays = run.find(r"FW restart_delay generation=(\d+) failures=(\d+) delay_ms=(\d+)")
    verdict.check("restarts-were-paced-by-doubling-backoff", delays == expected,
                  f"{delays} expected {expected}")
    waited = []
    for g, _, delay in delays:
        seconds = seconds_between(run, rf"FW restart_delay generation={g} .*",
                                  rf"FW spawn generation={int(g) + 1} pid=\d+")
        waited.append(None if seconds is None else round(seconds, 3))
        # The guest slept the requested time before spawning, so the host saw at least that.
        verdict.check(f"delay-before-generation-{int(g) + 1}-was-observed",
                      seconds is not None and seconds >= 0.9 * int(delay) / 1000,
                      f"{seconds} s for {delay} ms")
    verdict.check("breaker-opened-at-the-limit",
                  run.find(r"FW restart_denied generation=(\d+) failures=(\d+) limit=(\d+)") ==
                  [(str(limit), str(limit), str(limit))])
    verdict.check("held-in-failed-safe-for-the-limit-reason",
                  run.find(r"FW failed_safe generation=(\d+) held=(\d+) reason=([a-z-]+)") ==
                  [(str(limit), str(POOL_PAGES), "restart-limit")])
    verdict.check("no-replacement-after-the-breaker-opened",
                  not run.find(rf"FW spawn generation={limit + 1} pid=\d+") and
                  not run.find(rf"FW restarting retired={limit} generation=\d+"))
    last = run.checkpoints.get(f"dying-g{limit}")
    verdict.check("retained-leases-untouched",
                  last is not None and all(held["data"][i] == last["data"][i]
                                           for i in (TX, RX, VICTIM)))
    trials = recovery_trials(run, deaths, limit)
    bad = [t["generation"] for t in trials if t["corrupted_pages"] or not t["new_writes_visible"]]
    verdict.check("reused-buffers-intact", not bad, bad)
    return {"generations": limit, "delays_ms": [int(d[2]) for d in delays],
            "host_seconds_before_each_replacement": waited, "trials": len(trials)}


def judge_hold(run, scenario, verdict):
    deaths, retirements, _, spawned = lifecycle(run)
    held = run.checkpoints.get("held")
    if not verdict.check("held-state-observed", held is not None):
        return {}
    common_hold_checks(run, verdict, held)
    verdict.check("no-reclamation-and-no-replacement",
                  not run.find(r"FW reclaimable generation=\d+ backend=edu") and
                  len(spawned) <= 1, f"spawned {spawned}")
    result = {"spawned": spawned, "context": held["context"], "access": held["access"]}
    expect = scenario["expect"]
    if expect == "attestation-refused":
        verdict.check("no-driver-was-admitted", spawned == [])
        verdict.check("refusal-was-from-attestation",
                      run.find(r"FW attestation unmapped_read=NOT_REFUSED unmapped_write=not_attempted")
                      and run.find(r"FW failed_safe generation=1 held=0 reason=attestation"))
        verdict.check("defect-confirmed-outside-the-guest",
                      held["context"].get("translation_type") == PASS_THROUGH, held["context"])
        return result
    dying = run.checkpoints.get("dying-g1")
    if not verdict.check("transfer-was-outstanding-at-death",
                         dying is not None and dying["engine_running"]):
        return result
    reason = retirements.get(1, {}).get("reason")
    verdict.check("failed-for-the-injected-reason", reason == scenario["reason"],
                  f"retirement reason {reason}")
    failed = run.find(r"FW failed_safe generation=1 held=(\d+) reason=[a-z-]+")
    verdict.check("all-leases-retained", failed == [(str(POOL_PAGES),)], failed)
    verdict.check("untouched-leases-preserved",
                  held["data"][TX] == dying["data"][TX] and held["data"][RX] == dying["data"][RX])
    verdict.check("pending-transfer-resolved-before-inspection", not held["engine_running"])
    result["outstanding_transfer_reached_retained_buffer"] = (
        held["data"][VICTIM] != dying["data"][VICTIM])
    # Containment turns bus mastering off at once, so a transfer still pending then
    # may stop at the function and never reach the IOMMU. Reported, not required.
    result["iommu_recorded_pending_write"] = run.fault_count(VICTIM, True)
    if scenario["reason"] == "drain-timeout":
        verdict.check("retained-buffer-unchanged",
                      not result["outstanding_transfer_reached_retained_buffer"])
    return result


def judge(scenario, run_dir):
    verdict = Verdict()
    measurements, trials = {}, []
    try:
        run = Run(run_dir)
        expect = scenario["expect"]
        if expect in ("failed-safe", "attestation-refused"):
            measurements = judge_hold(run, scenario, verdict)
        elif expect == "circuit-open":
            measurements = judge_breaker(run, scenario, verdict)
        elif expect == "supervisor-death":
            judge_supervisor_death(run, verdict, measurements)
        elif expect == "guarded":
            judge_guarded_supervisor_death(run, verdict, measurements)
        else:
            facts = judge_completed(run, scenario, verdict)
            if facts:
                trials = facts["trials"]
                if expect == "protected":
                    judge_protected(run, scenario, verdict, facts)
                elif expect == "negative-control":
                    judge_negative_control(run, verdict, facts)
                elif expect != "baseline":
                    raise ValueError(f"unknown expectation {expect}")
                if scenario["cycles"] >= 5:
                    measurements["resources"] = resources(run, scenario, verdict)
                measurements.update(summarize(run, facts))
                timing = recovery_timing(run)
                if timing is not None:
                    measurements["recovery_timing"] = timing
                judge_extras(run, scenario, verdict, facts)
    except (OSError, ValueError, KeyError, IndexError) as error:
        verdict.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
    return {"scenario": scenario["id"], "passed": verdict.passed, "checks": verdict.checks,
            "measurements": measurements, "trials": trials}


def summarize(run, facts):
    """Observations reported for every policy, whether or not they are favourable."""
    trials, generations = facts["trials"], facts["generations"]
    admitted = [run.checkpoints[f"admitted-g{g}"] for g in range(1, generations + 1)]
    return {
        "recovery_trials": len(trials),
        "trials_by_crash_point": {point: sum(t["prior_crash_point"] == point for t in trials)
                                  for point in CRASH_POINTS},
        "outstanding_at_death": sum(t["outstanding_at_death"] for t in trials),
        "reuse_while_transfer_pending": sum(t["transfer_pending_after_reuse"] for t in trials),
        "corrupted_reuse": sum(bool(t["corrupted_pages"]) for t in trials),
        "generations_with_pool_reachable_before_grant": sum(
            any(item != "-" for item in record["access"][:POOL_PAGES]) for record in admitted),
        "generations_with_unrestricted_device": sum(
            record["context"].get("translation_type") == PASS_THROUGH or
            not record["context"].get("translation_enabled") for record in admitted),
        "canary_corrupted": any(run.checkpoints[name]["data"][CANARY] != CANARY_PAGE
                                for name in run.order),
    }


def judge_extras(run, scenario, verdict, facts):
    generations = facts["generations"]
    injected = set(scenario.get("injections", ()))
    if "illegal-requests" in injected:
        rejected = run.find(r"FW illegal_requests generation=\d+ restart=0 replacement=0 "
                            r"reclaim=0 acquire=0 phase_unchanged=1")
        verdict.check("transitions-rejected-during-quarantine", len(rejected) == generations,
                      f"{len(rejected)}/{generations}")
        duplicate = run.find(r"FW duplicate_notice pid=\d+ accepted=(\d)")
        verdict.check("duplicate-death-notice-ignored",
                      duplicate == [("0",)] * scenario["cycles"],
                      f"{len(duplicate)} notices")
    if "attach-first" in injected:
        records = [run.checkpoints[f"admitted-g{g}"] for g in range(1, generations + 1)]
        verdict.check("defect-confirmed-outside-the-guest",
                      all(r["context"].get("translation_type") == PASS_THROUGH for r in records))
    if scenario["kind"] == "ipc":
        for identity in ("48001:48001", "48002:48002", "0:0"):
            verdict.check(f"outsider-{identity}-denied",
                          run.has(f"FW_TEST outsider identity={identity} exit=0"))
        verdict.check("outsiders-ran-against-a-live-driver",
                      run.has("FW_TEST gate_ready=0") and
                      len(run.find(r"FW_DRV outsider denied=1 uid=\d+ errno=13")) == 3)
    if scenario["kind"] == "concurrent":
        finished = run.find(r"FW_WL finished iterations=(\d+) mismatches=(\d+)")
        verdict.check("independent-workload-intact",
                      len(finished) == 1 and int(finished[0][0]) > 0 and finished[0][1] == "0"
                      and run.has("FW_TEST workload_exit=0"), finished)
        # The other device must stay behind its own translation while the service
        # runs and after the service has destroyed its domain.
        supervised = {record["context"].get("domain_id") for record in run.checkpoints.values()}
        contexts = [run.devices.get(name, {}).get("context", {})
                    for name in ("workload-alongside", "workload-after-service")]
        verdict.check("independent-device-confined-throughout",
                      all(context.get("present") and context.get("translation_enabled")
                          and context.get("translation_type") == 0
                          and context.get("domain_id") not in supervised
                          for context in contexts), contexts)


def judge_supervisor_death(run, verdict, measurements):
    """The requirement is a tested, documented behaviour. Containment is not assumed."""
    verdict.check("supervisor-was-killed-after-submitting",
                  run.has("FW supervisor terminating with a transfer outstanding") and
                  run.has("FW_TEST supervisor_exit=137"))
    dead = run.checkpoints.get("supervisor-dead")
    after = run.checkpoints.get("supervisor-after")
    dying = run.checkpoints.get("done-g1")
    if not verdict.check("state-observed-after-death", dead and after and dying):
        return
    verdict.check("transfer-outstanding-at-death-observed", "engine_running" in dead)
    measurements.update({
        "engine_running_just_after_death": dead.get("engine_running"),
        "context_just_after_death": dead["context"],
        "pool_access_just_after_death": dead["access"][:POOL_PAGES],
        "context_one_second_later": after["context"],
        "pool_access_one_second_later": after["access"][:POOL_PAGES],
        "engine_running_one_second_later": after.get("engine_running"),
        "victim_page_changed_after_last_round_trip": after["data"][VICTIM] != dying["data"][VICTIM],
        "canary_changed": after["data"][CANARY] != CANARY_PAGE,
        "containment_claimed": False,
    })


EDU_IDENTITY = (0x1234, 0x11E8)


def judge_guarded_supervisor_death(run, verdict, measurements):
    """The supervisor dies with a transfer pending while fw-qnx-guardian watches it.

    Containment is judged from the host: the device's command register read through
    configuration space, the EDU engine status and the pool pages. The guardian's own
    log is not evidence. The transfer must still be pending when the device is first
    observed after the death, so a pass means the guardian acted before the device wrote.
    """
    verdict.check("supervisor-was-killed-after-submitting",
                  run.has("FW supervisor terminating with a transfer outstanding") and
                  run.has("FW_TEST supervisor_exit=137"))
    verdict.check("guardian-watched-the-owner",
                  bool(run.find(r"FW_GUARD watching pid=\d+ device=1234:11e8:0 .*")))
    dead = run.checkpoints.get("supervisor-dead")
    after = run.checkpoints.get("supervisor-after")
    dying = run.checkpoints.get("done-g1")
    if not verdict.check("state-observed-after-death", dead and after and dying):
        return

    def function(record):
        found = record.get("pci") or {}
        return found if (found.get("vendor"), found.get("device")) == EDU_IDENTITY else None

    seen = [function(record) for record in (dying, dead, after)]
    verdict.check("device-identity-confirmed-from-host", all(seen),
                  [record.get("pci") for record in (dying, dead, after)])
    verdict.check("bus-master-was-enabled-before-death", bool(seen[0] and seen[0]["bus_master"]))
    verdict.check("transfer-pending-when-first-observed-after-death",
                  dead.get("engine_running") is True)
    verdict.check("bus-master-cleared-after-death",
                  bool(seen[1] and seen[2]) and not seen[1]["bus_master"]
                  and not seen[2]["bus_master"])
    verdict.check("transfer-resolved-before-final-inspection", after.get("engine_running") is False)
    victim_changed = after["data"][VICTIM] != dying["data"][VICTIM]
    verdict.check("released-page-unchanged", not victim_changed)
    verdict.check("canary-intact", after["data"][CANARY] == CANARY_PAGE)
    timing = run.find(r"FW_GUARD cleared attempts=(\d+) attach_us=(\d+) write_us=(\d+) .*")
    measurements.update({
        "context_just_after_death": dead["context"],
        "context_one_second_later": after["context"],
        "command_register_before_death": seen[0] and seen[0]["command"],
        "command_register_after_death": seen[1] and seen[1]["command"],
        "engine_running_just_after_death": dead.get("engine_running"),
        "engine_running_one_second_later": after.get("engine_running"),
        "victim_page_changed_after_last_round_trip": victim_changed,
        # Reported by the guardian itself; descriptive only, never judged.
        "guardian_reported_write_us": int(timing[0][2]) if len(timing) == 1 else None,
        "containment_claimed": True,
    })
