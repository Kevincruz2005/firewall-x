"""Judge one native driver-rollback run.

A faulty update of the EDU example driver is killed with a transfer in the engine,
generation after generation, until the restart breaker opens. With a fallback
configured the supervisor rolls back once to it. Page contents, device page
tables, the engine's RUN bit and the PCI command register come from the paused
emulator; rejected device writes from the VT-d trace. Guest lines are used for
the lifecycle (which generation ran which build, what the supervisor decided).
"""

from proof.qnx_matrix_oracle import (CANARY, CANARY_PAGE, PASS_THROUGH, POOL_PAGES, RX, SENTINEL,
                                     TX, VICTIM, ZERO_PAGE, Run, Verdict, common_hold_checks,
                                     page)

FALLBACK = "/proc/boot/fw-qnx-edu-driver"
FAULTY = "/proc/boot/fw-qnx-edu-driver-update"
OWNED = ["rw", "rw", "rw", "r", "-"]
CLOSED = ["-", "-", "-", "r", "-"]


def ints(rows):
    return [int(row[0]) if isinstance(row, tuple) else int(row) for row in rows]


def judge_generations(run, verdict, faulty, good):
    """Checks shared by every rollback scenario for the generations that ran."""
    records = [run.checkpoints[name] for name in run.order]
    verdict.check("translation-on-at-every-checkpoint",
                  records and all(r["context"].get("present") and
                                  r["context"].get("translation_type") != PASS_THROUGH
                                  for r in records))
    verdict.check("sentinel-never-written", all(r["data"][SENTINEL] == ZERO_PAGE for r in records))
    verdict.check("canary-never-written", all(r["data"][CANARY] == CANARY_PAGE for r in records))
    generations = faulty + good
    builds = ints(run.find(r"FW_DRV build=update generation=(\d+)"))
    verdict.check("faulty-build-ran-exactly-the-expected-generations", builds == faulty, builds)
    deaths = ints(run.find(r"FW_DRV dying generation=(\d+) point=outstanding"))
    verdict.check("every-faulty-generation-died-with-a-transfer-outstanding", deaths == faulty,
                  deaths)
    running = [g for g in faulty
               if not run.checkpoints.get(f"dying-g{g}", {}).get("engine_running")]
    verdict.check("engine-running-at-every-faulty-death", not running, running)
    intact, tables = [], []
    for g in generations:
        marked, check = run.checkpoints.get(f"marked-g{g}"), run.checkpoints.get(f"verify-g{g}")
        admitted = run.checkpoints.get(f"admitted-g{g}")
        if not (marked and check and admitted):
            intact.append((g, "missing"))
            continue
        expected = [page(g, slot) for slot in range(POOL_PAGES)]
        if marked["data"][:POOL_PAGES] != expected or check["data"][:POOL_PAGES] != expected:
            intact.append(g)
        if admitted["access"] != CLOSED or marked["access"] != OWNED:
            tables.append((g, admitted["access"], marked["access"]))
    verdict.check("reused-pages-intact-in-every-generation", not intact, intact)
    verdict.check("device-page-tables-match-ownership", not tables, tables)
    attested = len(run.find(r"FW attestation unmapped_read=refused unmapped_write=refused"))
    verdict.check("attested-before-every-generation", attested == len(generations),
                  f"{attested}/{len(generations)}")
    rejected = run.fault_count(VICTIM, True)
    verdict.check("emulator-rejected-each-outstanding-write", rejected == len(faulty),
                  f"{rejected} rejected writes for {len(faulty)} in-flight deaths")
    retirements = run.find(r"FW retirement generation=(\d+) policy=firewall outstanding=[01] "
                           r"held=(\d+) revoked=(\d+) probes_refused=(\d+) reason=([a-z-]+)")
    clean = [r for r in retirements if r[1] == r[2] == r[3] == str(POOL_PAGES) and r[4] == "none"]
    verdict.check("every-retirement-revoked-and-probed", len(clean) == len(retirements) and
                  ints(retirements) == generations, retirements)
    return {"faulty_generations": faulty, "known_good_generations": good,
            "rejected_in_flight_writes": rejected}


def judge(scenario, run_dir):
    verdict = Verdict()
    measurements = {}
    try:
        run = Run(run_dir)
        limit = scenario["restart"]["limit"]
        kind = scenario["kind"]
        spawned = ints(run.find(r"FW spawn generation=(\d+) pid=\d+"))
        rollbacks = run.find(r"FW rollback generation=(\d+) failures=(\d+) driver=(\S+)")
        denied = ints(run.find(r"FW restart_denied generation=(\d+) failures=\d+ limit=\d+"))
        if kind == "rollback":
            final = scenario["cycles"] + 1
            faulty, good = list(range(1, limit + 1)), list(range(limit + 1, final + 1))
            verdict.check("every-generation-ran", spawned == faulty + good, spawned)
            verdict.check("rolled-back-once-to-the-known-good-driver",
                          rollbacks == [(str(limit), str(limit), FALLBACK)], rollbacks)
            verdict.check("breaker-opened-once", denied == [limit], denied)
            measurements = judge_generations(run, verdict, faulty, good)
            unmatched = [g for g in good
                         if (str(g), "1") not in run.find(
                             r"FW_DRV roundtrip generation=(\d+) matched=([01])")]
            verdict.check("known-good-round-trips-matched", not unmatched, unmatched)
            late = [g for g in good
                    if run.checkpoints.get(f"done-g{g}", {}).get("data", [None] * 3)[VICTIM]
                    != page(g, VICTIM)]
            verdict.check("idle-lease-untouched-after-round-trip", not late, late)
            verdict.check("finished-and-released",
                          run.has(f"FW_DRV final generation={final}") and
                          run.has("FW_BACKING released") and run.has("FW_TEST supervisor_exit=0"))
            verdict.check("no-hold", not run.find(r"FW failed_safe .*"))
        else:
            last = 2 * limit if kind == "rollback-hold" else limit
            faulty = list(range(1, last + 1))
            verdict.check("every-generation-ran", spawned == faulty, spawned)
            expected = [(str(limit), str(limit), FAULTY)] if kind == "rollback-hold" else []
            verdict.check("rollback-as-configured", rollbacks == expected, rollbacks)
            opened = [limit, last] if kind == "rollback-hold" else [limit]
            verdict.check("breaker-opened-at-each-limit", denied == opened, denied)
            held = run.checkpoints.get("held")
            if verdict.check("held-state-observed", held is not None):
                common_hold_checks(run, verdict, held)
                verdict.check("held-in-failed-safe-for-the-limit-reason",
                              run.find(r"FW failed_safe generation=(\d+) held=(\d+) reason=([a-z-]+)")
                              == [(str(last), str(POOL_PAGES), "restart-limit")])
                dying = run.checkpoints.get(f"dying-g{last}")
                verdict.check("retained-leases-untouched",
                              dying is not None and all(held["data"][i] == dying["data"][i]
                                                        for i in (TX, RX)))
            measurements = judge_generations(run, verdict, faulty, [])
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        verdict.check("evidence-is-readable-and-complete", False, f"{type(error).__name__}: {error}")
    return {"scenario": scenario["id"], "passed": verdict.passed, "checks": verdict.checks,
            "measurements": measurements, "trials": []}
