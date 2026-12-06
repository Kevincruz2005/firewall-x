"""The frozen evaluation set and prediction parsing stay reproducible."""

import hashlib
import json
import unittest

from ai import mutate, predict


class FrozenSetTest(unittest.TestCase):
    def test_generator_reproduces_the_frozen_set(self):
        frozen = predict.frozen()
        text = predict.DRIVER.read_text(encoding="utf-8")
        self.assertEqual(frozen["driver_sha256"], hashlib.sha256(text.encode()).hexdigest())
        generated = {f"G{n:03d}": item for n, item in enumerate(mutate.mutants(text), 1)}
        self.assertEqual(frozen["generated"], len(generated))
        for entry in frozen["mutants"]:
            mutant = generated[entry["generator_id"]]
            self.assertEqual(entry["source_sha256"],
                             hashlib.sha256(mutant["text"].encode()).hexdigest(), entry["id"])
            self.assertNotEqual(text, mutant["text"])

    def test_prompts_name_no_operator_and_cover_every_item_once(self):
        seen = []
        for number in range(1, predict.CHUNKS + 1):
            prompt = predict.render(number)
            for operator in ("STMT-DEL", "STMT-SWAP", "COND-NEG", "CONST-ZERO", "CONST-DBL"):
                self.assertNotIn(operator, prompt)
            seen += predict.chunk_ids(number)
        self.assertEqual(len(seen), len(set(seen)))
        self.assertEqual(len(predict.frozen()["mutants"]) + 1, len(seen))

    def test_prediction_parser_expands_and_rejects(self):
        good = json.dumps({"items": [{"id": "M001", "violations": [
            {"scenarios": ["spurious-*"], "properties": ["did-not-complete"],
             "confidence": 0.5}]}]})
        parsed = predict.parse("text " + good, ["M001"])
        self.assertEqual(10, len(parsed["M001"]["pairs"]))
        with self.assertRaises(ValueError):
            predict.parse(good, ["M001", "M002"])
        with self.assertRaises(ValueError):
            predict.parse(good.replace("did-not-complete", "made-up"), ["M001"])


if __name__ == "__main__":
    unittest.main()
