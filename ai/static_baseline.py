"""Conventional static analysis baseline: GCC -fanalyzer on a host build.

    python3 -m ai.static_baseline          # writes ai/eval/static.json

A variant is flagged when any (warning option, function) count exceeds the
unmodified driver's. Pre-registered in ai/eval/PREREGISTRATION.md.
"""

import collections
import concurrent.futures
import json
import re
import subprocess
import tempfile
from pathlib import Path

from ai import evalset, predict

ROOT = Path(__file__).resolve().parent.parent
FLAGS = ["gcc", "-std=gnu11", "-O0", "-Wall", "-Wextra", "-fanalyzer", "-fdiagnostics-color=never",
         "-Iai/nuttx/include", "-c", "-o"]


def warnings(source, work):
    result = subprocess.run(FLAGS + [str(work / (source.stem + ".host.o")), str(source)],
                            cwd=ROOT, capture_output=True, text=True, timeout=120,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if result.returncode != 0:
        raise RuntimeError(f"{source.name} does not build on the host: {result.stderr[-400:]}")
    function = "(file)"
    counts = collections.Counter()
    for line in result.stderr.splitlines():
        header = re.search(r": In function '(\w+)':$", line)
        if header:
            function = header.group(1)
        elif line.endswith(": At top level:"):
            function = "(file)"
        found = re.search(r": warning: .*\[(-W[\w=-]+)\]", line)
        if found:
            counts[(found.group(1), function)] += 1
    return counts


def main():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        original = warnings(evalset.DRIVER, work)
        sources = {entry["id"]: evalset.materialize(entry, work)
                   for entry in predict.frozen()["mutants"]}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            found = dict(zip(sources, pool.map(lambda s: warnings(s, work), sources.values())))
    flagged = {}
    for name, counts in found.items():
        extra = counts - original
        if extra:
            flagged[name] = sorted(f"{option} in {function} x{count}"
                                   for (option, function), count in extra.items())
    version = subprocess.run(["gcc", "--version"], capture_output=True, text=True).stdout
    (predict.EVAL / "static.json").write_text(json.dumps(
        {"compiler": version.splitlines()[0], "command": " ".join(FLAGS[:-1]),
         "original_warnings": sorted(f"{o} in {f} x{n}" for (o, f), n in original.items()),
         "flagged": flagged}, indent=1) + "\n", encoding="utf-8")
    print(f"flagged {len(flagged)} of {len(found)} variants")


if __name__ == "__main__":
    main()
