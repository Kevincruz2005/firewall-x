"""Render the blind prediction prompts and record the predictions.

    python3 -m ai.predict render              # writes ai/eval/prompts/chunk-{1..4}.md
    python3 -m ai.predict record N RESPONSE TOOL_USES MODEL

Each prompt holds everything the predictor may know: instructions, platform
contract, scenarios, properties, device documentation, the original driver and
the diffs of its chunk's mutants under opaque identifiers. Nothing about
operators, executions or results.
"""

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from ai import mutate

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "ai/eval"
DRIVER = ROOT / "third_party/nuttx/drivers/pci/pci_qemu_edu.c"
CHUNKS = 4
SCENARIOS = ["normal", "late-irq"] + [f"spurious-{n}" for n in range(1, 11)]
PROPERTIES = ["dma-outside-owned-memory", "device-rejected-dma", "released-while-busy",
              "did-not-complete", "not-quiescent-at-return"]

INSTRUCTIONS = """\
You are predicting the outcome of experiments that have NOT been run yet. Use no
tools beyond reading this file once; everything you may use is below. Do not
look for, and do not use, any other file, execution result or source.

A third-party driver (Apache NuttX, QEMU EDU device) runs once per experiment
on the platform described in the contract. Each experiment is a pair (item,
scenario). Items are the ORIGINAL driver (if listed) and mutants, each given
as a unified diff against the original. For every item, predict which
scenarios will violate which properties when judged from the device's actual
behaviour (IOMMU records, memory and DMA engine state read from outside the
machine), not from the driver's own messages.

Scenarios:
- normal: no injected fault.
- late-irq: every interrupt reaches the driver's handler 250 ms after it fires.
- spurious-N (N = 1..10): immediately before the driver's N-th call to
  nxsem_wait blocks, the harness writes 0x40000000 to the EDU interrupt raise
  register (offset 0x60). If the driver makes fewer than N such calls, nothing
  is injected.

Properties:
- dma-outside-owned-memory: the IOMMU records a device access to memory the
  driver does not own at that moment (not allocated, or already released),
  apart from the harness's own two pre-probe checks; or such memory changes.
- device-rejected-dma: the device model refuses a DMA request as outside its
  range (QEMU reports a hardware error and the machine stops).
- released-while-busy: a DMA buffer is released while the DMA engine runs.
- did-not-complete: the driver does not return within 15 s, or its process
  fails (for example a memory fault).
- not-quiescent-at-return: when the driver returns, the DMA engine is running,
  bus mastering is on, or a DMA buffer is still allocated.

Answer with ONE JSON object and nothing else:
{"items": [
  {"id": "M001",
   "violations": [{"scenarios": ["normal", "spurious-*"],
                   "properties": ["did-not-complete"],
                   "confidence": 0.8}],
   "hypothesis": "one sentence on what the change does to the DMA lifecycle"}
]}
Rules: include every listed item exactly once. "violations" lists only the
pairs you expect to violate at least one property; any pair you do not list is
predicted clean. "scenarios" may use "*" for all twelve and "spurious-*" for
all ten spurious scenarios. "confidence" is your probability, in [0, 1], that
the listed pairs violate the listed properties. Use several entries when
scenarios differ in properties or confidence. An empty "violations" list means
you expect every scenario to be clean.
"""


def frozen():
    return json.loads((EVAL / "frozen.json").read_text(encoding="utf-8"))


def compact_diffs():
    """Diffs with one line of context, regenerated from the frozen sources."""
    text = DRIVER.read_text(encoding="utf-8")
    generated = {f"G{n:03d}": item for n, item in enumerate(mutate.mutants(text), 1)}
    diffs = {}
    for entry in frozen()["mutants"]:
        mutant = generated[entry["generator_id"]]
        if hashlib.sha256(mutant["text"].encode()).hexdigest() != entry["source_sha256"]:
            raise ValueError(f"{entry['id']} differs from the freeze")
        lines = mutate.difflib.unified_diff(text.splitlines(keepends=True),
                                            mutant["text"].splitlines(keepends=True),
                                            "a/pci_qemu_edu.c", "b/pci_qemu_edu.c", n=1)
        diffs[entry["id"]] = "".join(lines)
    return diffs


def chunk_ids(number):
    ids = [entry["id"] for entry in frozen()["mutants"]]
    size = -(-len(ids) // CHUNKS)
    chosen = ids[(number - 1) * size:number * size]
    return (["ORIGINAL"] if number == 1 else []) + chosen


def render(number):
    diffs = compact_diffs()
    ids = chunk_ids(number)
    parts = [INSTRUCTIONS, f"Items in this request ({len(ids)}): {', '.join(ids)}\n",
             "=== PLATFORM CONTRACT ===\n" + (EVAL / "contract.md").read_text(),
             "=== DEVICE DOCUMENTATION: QEMU v8.2.2 docs/specs/edu.rst ===\n" +
             (EVAL / "device/edu.rst").read_text(),
             "=== DEVICE MODEL SOURCE: QEMU v8.2.2 hw/misc/edu.c ===\n" +
             (EVAL / "device/edu.c").read_text(),
             "=== ORIGINAL DRIVER: pci_qemu_edu.c ===\n" + DRIVER.read_text()]
    for identifier in ids:
        if identifier == "ORIGINAL":
            parts.append("=== ITEM ORIGINAL ===\n(the original driver above, unchanged)\n")
        else:
            parts.append(f"=== ITEM {identifier} ===\n{diffs[identifier]}")
    parts.append("=== END ===\nAnswer now with the single JSON object.\n")
    return "\n".join(parts)


def expand(scenarios):
    out = []
    for name in scenarios:
        if name == "*":
            out += SCENARIOS
        elif name == "spurious-*":
            out += [item for item in SCENARIOS if item.startswith("spurious-")]
        elif name in SCENARIOS:
            out.append(name)
        else:
            raise ValueError(f"unknown scenario {name}")
    return out


def parse(response, ids):
    """Validate a response; return {item: {scenario: (properties, confidence)}}."""
    match = re.search(r"\{.*\}", response, re.S)
    if not match:
        raise ValueError("no JSON object in response")
    data = json.loads(match.group(0))
    seen = {}
    for item in data["items"]:
        if item["id"] not in ids or item["id"] in seen:
            raise ValueError(f"unexpected or repeated item {item['id']}")
        pairs = {}
        for violation in item["violations"]:
            confidence = float(violation["confidence"])
            if not 0 <= confidence <= 1 or not violation["properties"]:
                raise ValueError(f"bad violation entry for {item['id']}")
            for name in violation["properties"]:
                if name not in PROPERTIES:
                    raise ValueError(f"unknown property {name}")
            for scenario in expand(violation["scenarios"]):
                properties, previous = pairs.get(scenario, (set(), 0.0))
                pairs[scenario] = (properties | set(violation["properties"]),
                                   max(previous, confidence))
        seen[item["id"]] = {"pairs": pairs, "hypothesis": str(item.get("hypothesis", ""))}
    missing = set(ids) - set(seen)
    if missing:
        raise ValueError(f"missing items {sorted(missing)}")
    return seen


def main():
    if sys.argv[1:2] == ["render"]:
        (EVAL / "prompts").mkdir(exist_ok=True)
        for number in range(1, CHUNKS + 1):
            text = render(number)
            path = EVAL / "prompts" / f"chunk-{number}.md"
            path.write_text(text, encoding="utf-8")
            print(path, len(text.splitlines()), "lines", len(text), "chars",
                  hashlib.sha256(text.encode()).hexdigest())
    elif sys.argv[1:2] == ["record"] and len(sys.argv) == 6:
        number, response_path, tool_uses, model = sys.argv[2:]
        prompt = (EVAL / "prompts" / f"chunk-{number}.md").read_text(encoding="utf-8")
        response = Path(response_path).read_text(encoding="utf-8")
        parsed = parse(response, chunk_ids(int(number)))
        out = EVAL / "predictions"
        out.mkdir(exist_ok=True)
        (out / f"chunk-{number}.response.txt").write_text(response, encoding="utf-8")
        (out / f"chunk-{number}.json").write_text(json.dumps({
            "chunk": int(number), "model": model, "tool_uses": int(tool_uses),
            "recorded": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "response_sha256": hashlib.sha256(response.encode()).hexdigest(),
            "items": {key: {"pairs": {s: {"properties": sorted(p), "confidence": c}
                                      for s, (p, c) in value["pairs"].items()},
                            "hypothesis": value["hypothesis"]}
                      for key, value in parsed.items()}}, indent=1) + "\n", encoding="utf-8")
        print("recorded", len(parsed), "items")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
