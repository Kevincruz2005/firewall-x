# AI evaluation: results

`[NATIVE-HW-EMULATED]` ground truth, KVM, QNX 8.0 with VT-d enforcing. Predictions are model outputs. Scored by `make ai-eval` from [`ground_truth.json`](ground_truth.json) into [`results.json`](results.json), exactly as pre-registered in [PREREGISTRATION.md](PREREGISTRATION.md), except the section marked post-hoc.

## What was run
2,604 pairs (217 variants × 12 scenarios), each twice: 5,208 native boots from a clean clone of `85643b2`, the commit that holds the predictions. The run was paused once by the owner after about 50 runs and resumed; finished runs were kept and unfinished ones redone. No pair was re-run to resolve a disagreement.

- **Judged 2,571 pairs; 1,045 violate** at least one property (211 of 216 mutants violate in at least one scenario).
- **Inconclusive 33 pairs, excluded as pre-registered:** 9 pairs of `M075` (it removes `pci_enable_device`, so the host cannot read the device registers and the harness fails) and 24 pairs whose two repeats disagreed. Every disagreement is an `spurious-N` pair where one repeat also saw the engine still running when the driver returned and the other did not: `not-quiescent-at-return` depends on timing. It affects 22 variants, mostly at `spurious-10`.
- **The unmodified driver (control):** clean under `normal`, `late-irq` and `spurious-1`…`4`; under `spurious-5` it releases a buffer while the engine runs and the device writes into the released page (IOMMU refused, `dma-outside-owned-memory`, `released-while-busy`); under `spurious-10` it releases while busy and returns with the engine running. These are confirmed in this harness only. NuttX runs on flat memory, so the driver's use of a pointer as a bus address is not a NuttX defect.

## Pre-registered metrics (positive = at least one violation)

| Predictor | Pairs predicted positive | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| AI (confidence ≥ 0.5) | 1,026 | 1,025 | 1 | 20 | 0.999 | 0.981 |
| Static analysis (`gcc -fanalyzer`) | 229 | 94 | 135 | 951 | 0.411 | 0.090 |
| Random draw (same count as AI) | 1,026 | 434 | 592 | 611 | 0.423 | 0.415 |

**Read this with the base rate:** 41% of judged pairs violate, almost all because every variant inherits the original's `spurious-5` and `spurious-10` violations. Variant-level scores are therefore close to meaningless: the AI found 211 of 211 violating variants and static analysis 18, but there were only 5 clean variants.

Budget (executions in pairs; violating pairs / distinct violating variants found):

| K | AI by confidence | Systematic | Static first | Random draw |
|---|---|---|---|---|
| 25 | 25 / 3 | 7 / 7 | 9 / 6 | 13 / 12 |
| 100 | 100 / 9 | 29 / 29 | 32 / 6 | 38 / 33 |
| 300 | 300 / 25 | 88 / 63 | 116 / 40 | 126 / 84 |

The AI's ranking finds the most violating pairs but the fewest distinct variants: it ranks many scenarios of the same few mutants first. For finding *new* defective variants per execution it is worse than systematic order.

Per property, the AI's pair-and-property precision and recall: `dma-outside-owned-memory` 0.98 / 1.00, `device-rejected-dma` 0.90 / 1.00, `released-while-busy` 0.99 / 1.00, `did-not-complete` 0.92 / 0.96, `not-quiescent-at-return` 0.96 / 0.98; overall 0.947 / 0.979 (77 false positives, 30 false negatives).

## The pre-registered mutant-induced metric is misleading as defined
It counts an AI prediction "violates" against a truth "differs from ORIGINAL", so a correct original-like prediction is scored as a false positive: AI precision 0.758, recall 0.940 (248 FP, 50 FN); static 0.323 / 0.089. Reported for completeness. [`results.json`](results.json) holds it.

## Post-hoc analysis (added after seeing results; not pre-registered)
- The AI's predicted violation set matches the true set exactly on **2,477 of 2,571 pairs (96.3%)**. A baseline that says "every variant behaves like the original" matches 1,731 of 2,559 (67.6%).
- Mutant-induced, with the AI's prediction compared against its own prediction for the original: 801 of 828 changed pairs found, 1 false positive (precision 0.999, recall 0.967).
- All of the AI's missed pairs come from a few mutants. `M068` (deletes `up_enable_irq` before the first wait) and `M201` (a constant changed from 5 to 0 at line 249) hang in every scenario; the AI called both harmless. The contract did not say that an interrupt is held until enabled at the start, a gap in what the predictor was told; the cause for `M201` was not investigated. `M174` and `M203` account for three more.
- The AI had never seen the observations of the original driver; it predicted the `spurious-5` and `spurious-10` violations from the source alone.

## Limits
One driver, one device, one injected fault family, mutants written by an operator set that never saw the properties. Mutants are machine-made, not real bugs. The predictor was one model family, one run per chunk. A DMA command the device silently ignores is not observable, and `not-quiescent-at-return` is timing dependent. Not a statement about NuttX's behaviour on its own platforms.
