"""Judge the native interrupt runs.

Both runs replay the crash-outstanding plan with --interrupts: each generation
but the last is killed with a transfer in the engine that will raise the device's
interrupt. Every memory check of the fault-matrix judge applies unchanged.

What comes from outside the guest: the device's interrupt status, MSI Enable and
INTx Disable bits at each paused checkpoint, and the number of interrupt messages
the device had sent by then, from the emulator's trace. Which process was told of
a completion is a cross-check from the guest's lines.

irq-crash-outstanding  FIREWALL X. The dead generation's interrupt is never
                       sent: the message count stands at two for every completed
                       generation, though the refused writes show each dead
                       transfer ran to its end.
irq-crash-unsafe       unsafe immediate reuse. The same interrupt is sent after
                       the replacement was admitted, and the replacement is told
                       of a completion before it has submitted anything.
"""

from proof import qnx_matrix_oracle as matrix
from proof.qnx_matrix_oracle import Run, Verdict, first_failures

# Transfers a generation completes and waits for: one to and one from the device.
PER_GENERATION = 2


def counts(run, pattern):
    found = {}
    for groups in run.find(pattern):
        found[int(groups[0])] = found.get(int(groups[0]), 0) + 1
    return found


def interrupt_at(run, stage, generation):
    return run.checkpoints[f"{stage}-g{generation}"]["interrupt"]


def interrupt_checks(run, scenario, verdict):
    protected = scenario["policy"] == "firewall"
    generations = scenario["cycles"] + 1
    later = list(range(2, generations + 1))
    early = {int(g): int(n) for g, n in run.find(r"FW_DRV irq_early generation=(\d+) count=(\d+)")}
    completions = counts(run, r"FW_DRV irq_completion generation=(\d+)")
    delivered = [(int(g), int(s)) for g, s in
                 run.find(r"FW irq_delivered generation=(\d+) submitter=(\d+)")]
    records = [run.checkpoints[name] for name in run.order]
    verdict.check("msi-enabled-and-intx-disabled-at-every-checkpoint",
                  records and all(r["interrupt"]["msi_enabled"] and r["interrupt"]["intx_disabled"]
                                  for r in records))
    waited = [(g, completions.get(g)) for g in range(1, generations + 1)
              if completions.get(g) != PER_GENERATION]
    verdict.check("every-generation-waited-on-its-own-completions", not waited,
                  first_failures(waited))
    sent = {g: (interrupt_at(run, "admitted", g)["msi_writes"],
                interrupt_at(run, "verify", g)["msi_writes"]) for g in range(1, generations + 1)}
    total = interrupt_at(run, "done", generations)["msi_writes"]
    measurements = {
        "generations": generations,
        "interrupt_messages_sent": total,
        "completions_waited_for": sum(completions.values()),
        "replacements_told_of_a_completion_before_submitting":
            sum(1 for g in later if early.get(g)),
        "interrupts_sent_after_the_replacement_was_admitted":
            sum(sent[g][1] - sent[g][0] for g in later),
    }
    if protected:
        verdict.check("no-replacement-was-told-of-a-completion-it-did-not-submit",
                      sorted(early) == list(range(1, generations + 1)) and not any(early.values()) and
                      all(g == s for g, s in delivered), early)
        wrong = [(g, sent[g]) for g in range(1, generations + 1)
                 if sent[g] != ((g - 1) * PER_GENERATION,) * 2]
        verdict.check("dead-generations-sent-no-interrupt",
                      not wrong and total == generations * PER_GENERATION,
                      first_failures(wrong) or total)
        unclean = [g for g in later if interrupt_at(run, "admitted", g)["status"] or
                   interrupt_at(run, "verify", g)["status"]]
        verdict.check("replacement-found-no-interrupt-pending", not unclean, first_failures(unclean))
        retired = {int(g): (int(m), int(p)) for g, m, p in
                   run.find(r"FW irq_retired generation=(\d+) masked=([01]) pending=([01])")}
        verdict.check("masked-and-acknowledged-at-every-retirement",
                      retired == {g: (1, int(g < generations))
                                  for g in range(1, generations + 1)}, retired)
    else:
        missed = [g for g in later if not early.get(g)]
        verdict.check("replacement-was-told-of-the-dead-generations-completion", not missed,
                      first_failures(missed))
        quiet = [g for g in later if sent[g][1] != sent[g][0] + 1]
        verdict.check("interrupt-arrived-after-the-replacement-was-admitted", not quiet,
                      first_failures([(g, sent[g]) for g in quiet]))
        inherited = [(g, s) for g, s in delivered if g != s]
        verdict.check("delivery-crossed-generations", len(inherited) == len(later),
                      f"{len(inherited)} of {len(later)}")
    return measurements


def judge(scenario, run_dir):
    verdict = matrix.judge(scenario, run_dir)
    extra = Verdict()
    try:
        verdict["measurements"].update(interrupt_checks(Run(run_dir), scenario, extra))
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        extra.check("interrupt-evidence-is-readable-and-complete", False,
                    f"{type(error).__name__}: {error}")
    verdict["checks"] += extra.checks
    verdict["passed"] = verdict["passed"] and extra.passed
    return verdict
