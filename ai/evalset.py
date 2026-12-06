"""Build and freeze the AI evaluation set.

    python3 -m ai.evalset freeze   # needs the QNX SDK environment

Generates every mutant of the vendored driver with ai.mutate, compiles each
against the QNX adaptation layer, drops those that do not compile, assigns
opaque identifiers in a seeded random order and writes ai/eval/frozen.json.
The opaque order hides the operator and the source position from predictors.
"""

import concurrent.futures
import hashlib
import json
import random
import subprocess
import sys
from pathlib import Path

from ai import mutate

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "third_party/nuttx/drivers/pci/pci_qemu_edu.c"
BUILD = ROOT / "build/ai"
FROZEN = ROOT / "ai/eval/frozen.json"
SHUFFLE_SEED = 20261206
STRICT = ["-std=c11", "-Wall", "-Wextra", "-Werror", "-pedantic", "-Wconversion",
          "-Wsign-conversion"]
INCLUDES = ["-Iai/nuttx/include", "-Iai/nuttx", "-Iruntime/recovery", "-Iruntime/memory",
            "-Iruntime/supervisor", "-Iruntime/iommu", "-Iruntime/drivers", "-Iproof"]
SHIM_SOURCES = ["ai/nuttx/nuttx_api.c", "ai/nuttx/platform.c", "proof/qnx_checkpoint.c",
                "runtime/iommu/qnx_domain.c", "runtime/drivers/qnx_edu.c",
                "runtime/memory/qnx_backing.c"]
QCC = ["qcc", "-Vgcc_ntox86_64", "-D_QNX_SOURCE"]


def build_shim(directory):
    directory.mkdir(parents=True, exist_ok=True)
    objects = []
    for source in SHIM_SOURCES:
        target = directory / (Path(source).stem + ".o")
        subprocess.run(QCC + STRICT + INCLUDES + ["-c", source, "-o", str(target)],
                       cwd=ROOT, check=True)
        objects.append(target)
    return objects


def build_driver(source, objects, program):
    """Compile one driver variant and link it. Returns (built, compiler output)."""
    obj = program.with_suffix(".o")
    compiled = subprocess.run(QCC + ["-std=gnu11", "-Wall", "-Wextra", "-Iai/nuttx/include",
                                     "-c", str(source), "-o", str(obj)],
                              cwd=ROOT, capture_output=True, text=True)
    if compiled.returncode != 0:
        return False, compiled.stderr
    linked = subprocess.run(QCC + [str(obj)] + [str(item) for item in objects] +
                            ["-lsmmu", "-lpci", "-o", str(program)],
                            cwd=ROOT, capture_output=True, text=True)
    return linked.returncode == 0, compiled.stderr + linked.stderr


def digest(data):
    return hashlib.sha256(data).hexdigest()


def freeze():
    text = DRIVER.read_text(encoding="utf-8")
    generated = mutate.mutants(text)
    work = BUILD / "freeze"
    work.mkdir(parents=True, exist_ok=False)
    objects = build_shim(work / "shim")

    def compile_one(number_and_mutant):
        number, mutant = number_and_mutant
        identifier = f"G{number:03d}"
        source = work / f"{identifier}.c"
        source.write_text(mutant["text"], encoding="utf-8")
        built, output = build_driver(source, objects, work / identifier)
        return identifier, mutant, built, output

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(compile_one, enumerate(generated, 1)))
    kept = [item for item in results if item[2]]
    order = list(range(len(kept)))
    random.Random(SHUFFLE_SEED).shuffle(order)
    entries = []
    for opaque, position in enumerate(order, 1):
        identifier, mutant, _, _ = kept[position]
        entries.append({
            "id": f"M{opaque:03d}", "generator_id": identifier,
            "operator": mutant["operator"], "line": mutant["line"], "column": mutant["column"],
            "original": mutant["original"], "replacement": mutant["replacement"],
            "diff": mutate.unified(text, mutant["text"], DRIVER.name),
            "source_sha256": digest(mutant["text"].encode())})
    entries.sort(key=lambda entry: entry["id"])
    frozen = {
        "driver": str(DRIVER.relative_to(ROOT)), "driver_sha256": digest(text.encode()),
        "generator_sha256": digest((ROOT / "ai/mutate.py").read_bytes()),
        "shuffle_seed": SHUFFLE_SEED, "generated": len(results),
        "dropped_not_compiling": [{"generator_id": identifier, "operator": mutant["operator"],
                                   "line": mutant["line"], "error": output[-400:]}
                                  for identifier, mutant, built, output in results if not built],
        "mutants": entries}
    FROZEN.parent.mkdir(parents=True, exist_ok=True)
    FROZEN.write_text(json.dumps(frozen, indent=1) + "\n", encoding="utf-8")
    print(f"generated {len(results)} compiled {len(kept)} dropped {len(results) - len(kept)}")


def materialize(entry, directory):
    """Regenerate one frozen mutant's source and verify it against the freeze."""
    text = DRIVER.read_text(encoding="utf-8")
    for number, mutant in enumerate(mutate.mutants(text), 1):
        if f"G{number:03d}" == entry["generator_id"]:
            if digest(mutant["text"].encode()) != entry["source_sha256"]:
                raise ValueError(f"{entry['id']} no longer matches the freeze")
            path = directory / f"{entry['id']}.c"
            path.write_text(mutant["text"], encoding="utf-8")
            return path
    raise ValueError(f"{entry['id']} not generated")


if __name__ == "__main__":
    if sys.argv[1:] != ["freeze"]:
        sys.exit(__doc__)
    freeze()
