"""Score the predictors against native ground truth, as pre-registered.

    python3 -m ai.score GROUND_TRUTH.json [--out ai/eval/results.json]
"""

import argparse
import json
import random
from pathlib import Path

from ai import predict

RANDOM_SEED = 7
BUDGETS = (25, 100, 300)
THRESHOLD = 0.5


def items():
    return ["ORIGINAL"] + [entry["id"] for entry in predict.frozen()["mutants"]]


def systematic_order():
    by_source = ["ORIGINAL"] + [entry["id"] for entry in sorted(
        predict.frozen()["mutants"], key=lambda entry: entry["generator_id"])]
    return [(item, scenario) for scenario in predict.SCENARIOS for item in by_source]


def ai_predictions():
    merged = {}
    for number in range(1, predict.CHUNKS + 1):
        record = json.loads((predict.EVAL / "predictions" / f"chunk-{number}.json").read_text())
        for item, value in record["items"].items():
            for scenario, entry in value["pairs"].items():
                merged[(item, scenario)] = (set(entry["properties"]), entry["confidence"])
    return merged


def ratio(numerator, denominator):
    return None if denominator == 0 else round(numerator / denominator, 4)


def binary(truth, predicted, universe):
    tp = sum(1 for key in universe if key in predicted and key in truth)
    fp = sum(1 for key in universe if key in predicted and key not in truth)
    fn = sum(1 for key in universe if key not in predicted and key in truth)
    return {"true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "true_negatives": len(universe) - tp - fp - fn,
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn)}


def variants(pairs):
    return {item for item, _ in pairs}


def budget(order, truth, universe):
    ordered = [key for key in order if key in universe]
    result = {}
    for k in BUDGETS:
        executed = ordered[:k]
        hits = [key for key in executed if key in truth]
        result[str(k)] = {"violating_pairs": len(hits), "violating_variants": len(variants(hits))}
    return result


def score(ground):
    pairs = {tuple(name.split("|")): value for name, value in ground["pairs"].items()}
    universe = {key for key, value in pairs.items() if value["status"] == "judged"}
    truth = {key for key in universe if pairs[key]["violations"]}
    truth_property = {(key, name) for key in universe for name in pairs[key]["violations"]}
    induced = set()
    for item, scenario in universe:
        control = ("ORIGINAL", scenario)
        if control in universe and set(pairs[(item, scenario)]["violations"]) != \
                set(pairs[control]["violations"]):
            induced.add((item, scenario))

    predictions = ai_predictions()
    ai_positive = {key for key, (_, confidence) in predictions.items()
                   if confidence >= THRESHOLD and key in universe}
    ai_property = {(key, name) for key, (properties, confidence) in predictions.items()
                   if confidence >= THRESHOLD and key in universe for name in properties}
    static = json.loads((predict.EVAL / "static.json").read_text())["flagged"]
    static_positive = {key for key in universe if key[0] in static}

    order = systematic_order()
    rank = {key: index for index, key in enumerate(order)}
    ai_order = sorted(order, key=lambda key: (-predictions.get(key, (set(), 0.0))[1],
                                              key[0], rank[key]))
    static_order = sorted(order, key=lambda key: (key[0] not in static, rank[key]))
    shuffled = list(order)
    random.Random(RANDOM_SEED).shuffle(shuffled)
    drawn = {key for key in [k for k in shuffled if k in universe][:len(ai_positive)]}
    base = ratio(len(truth), len(universe))
    fraction = ratio(len(ai_positive), len(universe))

    result = {
        "pairs": len(pairs), "judged": len(universe), "inconclusive": len(pairs) - len(universe),
        "violating_pairs": len(truth), "violating_variants": len(variants(truth)),
        "original": {scenario: pairs[("ORIGINAL", scenario)] for scenario in predict.SCENARIOS},
        "by_property": {name: sum(1 for _, p in truth_property if p == name)
                        for name in predict.PROPERTIES},
        "pair_level": {
            "ai": binary(truth, ai_positive, universe),
            "static": binary(truth, static_positive, universe),
            "random_expected": {"precision": base, "recall": fraction},
            "random_draw": binary(truth, drawn, universe)},
        "variant_level": {
            "ai": binary(variants(truth), variants(ai_positive), variants(universe)),
            "static": binary(variants(truth), variants(static_positive), variants(universe))},
        "property_level": {"ai": {
            name: binary({k for k, p in truth_property if p == name},
                         {k for k, p in ai_property if p == name}, universe)
            for name in predict.PROPERTIES}},
        "mutant_induced": {
            "pairs": len(induced), "ai": binary(induced, ai_positive, universe),
            "static": binary(induced, static_positive, universe)},
        "budget": {"ai": budget(ai_order, truth, universe),
                   "systematic": budget(order, truth, universe),
                   "static": budget(static_order, truth, universe),
                   "random_draw": budget(shuffled, truth, universe),
                   "random_expected": {str(k): {"violating_pairs": round(k * base, 1)}
                                       for k in BUDGETS}},
    }
    overall = binary(truth_property, ai_property,
                     {(key, name) for key in universe for name in predict.PROPERTIES})
    result["property_level"]["ai"]["overall"] = overall
    return result


def post_hoc(ground):
    """Added after the results were seen; reported separately from the pre-registered metrics.

    The pre-registered mutant-induced metric compares the AI's "any violation" with
    "differs from ORIGINAL", which counts a correct original-like prediction as a false
    positive. Here the AI is judged by exact property-set match and by whether its
    predicted set differs from its own prediction for ORIGINAL.
    """
    pairs = {tuple(name.split("|")): value for name, value in ground["pairs"].items()}
    universe = {key for key, value in pairs.items() if value["status"] == "judged"}
    predictions = ai_predictions()

    def predicted(key):
        entry = predictions.get(key)
        return frozenset(entry[0]) if entry and entry[1] >= THRESHOLD else frozenset()

    def actual(key):
        return frozenset(pairs[key]["violations"])

    variants_only = {key for key in universe if key[0] != "ORIGINAL"}
    truth = {key for key in variants_only if ("ORIGINAL", key[1]) in universe
             and actual(key) != actual(("ORIGINAL", key[1]))}
    claimed = {key for key in variants_only if predicted(key) != predicted(("ORIGINAL", key[1]))}
    exact = sum(predicted(key) == actual(key) for key in universe)
    same = sum(actual(("ORIGINAL", key[1])) == actual(key) for key in variants_only)
    return {
        "exact_property_set_match": {"matched": exact, "pairs": len(universe),
                                     "rate": ratio(exact, len(universe))},
        "baseline_every_variant_behaves_like_original": {
            "matched": same, "pairs": len(variants_only), "rate": ratio(same, len(variants_only))},
        "mutant_induced": binary(truth, claimed, variants_only),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ground_truth", type=Path)
    parser.add_argument("--out", type=Path, default=predict.EVAL / "results.json")
    arguments = parser.parse_args()
    ground = json.loads(arguments.ground_truth.read_text())
    result = score(ground)
    result["post_hoc"] = post_hoc(ground)
    arguments.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({key: result[key] for key in
                      ("judged", "inconclusive", "violating_pairs", "pair_level", "budget", "post_hoc")},
                     indent=1))


if __name__ == "__main__":
    main()
