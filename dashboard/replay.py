"""Build docs/replay.html: one recorded crash, step by step, under unsafe reuse and FIREWALL X.

    make replay           # write docs/replay.html from the published full run
    make verify-published # also checks that the committed page matches the archive

Every value on the page is read from the published archive: page contents and
device permissions from the paused-machine snapshots, refused accesses from the
VT-d trace, process events from the guest console, totals from the recorded
verdicts. The two columns are two separate runs of the same crash plan. The
output is deterministic, so regenerating it must reproduce the committed file.
"""

import argparse
import hashlib
import json
import re
import sys
from html import escape
from pathlib import Path

from dashboard.timeline import describe
from proof import qnx_matrix_oracle as oracle

ROOT = Path(__file__).resolve().parent.parent
RUN = "qnx-matrix-full-kvm-7b2ee5c"
OUTPUT = ROOT / "docs" / "replay.html"
COLUMNS = (
    ("a-unsafe-outstanding", "Unsafe immediate reuse", "baseline A"),
    ("crash-outstanding", "FIREWALL X", "same crash plan"),
)
FAULT = re.compile(r"vtd_dmar_fault sid 0x([0-9a-f]+) fault (\d+) addr 0x([0-9a-f]+) write ([01])")
TIMED = re.compile(r"\s*(\d+\.\d+) (.*)")
SHOWN_BYTES = 16


class Column:
    """One scenario of the published run, read with the judge's own parser."""

    def __init__(self, run_root, scenario, title, subtitle):
        self.scenario, self.title, self.subtitle = scenario, title, subtitle
        self.dir = Path(run_root) / scenario
        self.run = oracle.Run(self.dir)
        self.times = {}
        for line in (self.dir / "timeline.log").read_text("ascii", "replace").splitlines():
            match = TIMED.fullmatch(line)
            if match:
                self.times.setdefault(match.group(2), match.group(1))
        self.faults = []
        for number, line in enumerate((self.dir / "vtd.log").read_text("ascii", "replace")
                                      .splitlines(), start=1):
            match = FAULT.search(line)
            if match and int(match.group(1), 16) == oracle.EDU_SOURCE_ID:
                self.faults.append((number, int(match.group(3), 16), match.group(4) == "1"))
        if len(self.faults) != len(self.run.faults):
            raise ValueError(f"{scenario}: VT-d fault parse disagrees with the judge")
        self.verdict = json.loads((self.dir / "verdict.json").read_text())
        self.expect = json.loads((self.dir / "scenario.json").read_text())["expect"]
        scenarios = json.loads((Path(run_root) / "matrix.json").read_text())["scenarios"]
        self.measured = next(item["measurements"] for item in scenarios if item["id"] == scenario)

    def time(self, prefix):
        found = [time for line, time in self.times.items() if line.startswith(prefix)]
        if not found:
            raise ValueError(f"{self.scenario}: no console line starting {prefix!r}")
        return found[0]

    def checkpoint_time(self, name):
        found = [time for line, time in self.times.items()
                 if line.startswith("FW_CHECKPOINT ") and f" name={name} " in line + " "]
        if len(found) != 1:
            raise ValueError(f"{self.scenario}: checkpoint {name} not found once on the console")
        return found[0]

    def line(self, pattern):
        found = self.run.find(pattern)
        if not found:
            raise ValueError(f"{self.scenario}: no console line matching {pattern!r}")
        return found[0]

    def buffers(self, name):
        record = self.run.checkpoints[name]
        owner = int(name.rsplit("-g", 1)[1])
        cells = []
        for index in range(oracle.POOL_PAGES):
            data = record["data"][index]
            written_by, content = describe(data)
            # The timeline's rule: an earlier generation's data in a buffer a later one wrote.
            stale = bool(written_by and written_by < owner
                         and name.startswith(("verify-", "done-", "dying-")))
            cells.append({
                "index": index,
                "content": content,
                "access": record["access"][index],
                "stale": stale,
                "bytes": data[:SHOWN_BYTES].hex(" "),
                "file": f"{self.scenario}/{record['pages'][index]['file']}",
                "sha256": hashlib.sha256(data).hexdigest(),
            })
        return record, cells

    def late_transfer(self):
        """The first crash's pending transfer into buffer 2 and the probe reads after it.

        Returns None when the run recorded no refused write into buffer 2, which is
        what unsafe reuse produces. Under FIREWALL X the refused write must be
        followed by one refused read at each pool page; anything else stops the build.
        """
        start = self.run.base + oracle.VICTIM * oracle.PAGE_BYTES
        end = start + oracle.PAGE_BYTES
        first = next((i for i, (_, address, write) in enumerate(self.faults)
                      if write and start <= address < end), None)
        if first is None:
            return None
        last = first
        while (last + 1 < len(self.faults) and self.faults[last + 1][2]
               and start <= self.faults[last + 1][1] < end):
            last += 1
        probes = self.faults[last + 1:last + 1 + oracle.POOL_PAGES]
        expected = [self.run.base + index * oracle.PAGE_BYTES for index in range(oracle.POOL_PAGES)]
        if [address for _, address, _ in probes] != expected or any(write for *_, write in probes):
            raise ValueError(f"{self.scenario}: refused transfer is not followed by the three "
                             "probe reads")
        written = (self.faults[last][1] + 4) - self.faults[first][1]
        return {"lines": (self.faults[first][0], self.faults[last][0]), "bytes": written,
                "probe_lines": (probes[0][0], probes[-1][0])}


def access_text(access):
    return {"-": "no mapping", "r": "read only", "rw": "read and write"}.get(access, access)


def render_buffers(cells, highlight=True):
    out = []
    for cell in cells:
        classes = ["buffer"]
        if cell["index"] == oracle.VICTIM and highlight:
            classes.append("victim")
        if cell["stale"]:
            classes.append("stale")
        flag = ('<p class="flag">STALE: written by the dead driver</p>' if cell["stale"] else "")
        out.append(f"""
        <div class="{' '.join(classes)}">
          <p class="name">Buffer {cell['index']}</p>
          <p class="content">{escape(cell['content'])}</p>{flag}
          <p class="access" data-access="{escape(cell['access'])}">device: {escape(access_text(cell['access']))}</p>
          <details><summary>bytes</summary>
            <code>{escape(cell['bytes'])} &hellip;</code>
            <span class="source">{escape(cell['file'])}<br>sha256 {cell['sha256']}</span>
          </details>
        </div>""")
    return "".join(out)


def checkpoint_step(column, name, says):
    record, cells = column.buffers(name)
    pending = "running" if record.get("engine_running") else "idle"
    return {
        "time": column.checkpoint_time(name),
        "says": says,
        "facts": [f"DMA engine: {pending}",
                  f"bus mastering: {'on' if record['pci']['bus_master'] else 'off'}"],
        "buffers": render_buffers(cells),
        "source": f"{column.scenario}/checkpoints.jsonl, checkpoint {name}",
    }


def retirement_step(column):
    held = column.line(r"FW quarantined generation=1 held=(\d+)")[0]
    outstanding, revoked, probes, reason = column.line(
        r"FW retirement generation=1 policy=[a-z]+ outstanding=(\d) held=\d+ revoked=(\d+) "
        r"probes_refused=(\d+) reason=([a-z-]+)")
    late = column.late_transfer()
    notice = column.line(r"FW exit generation=1 pid=\d+ kind=unexpected signal=9 notice=([a-z]+)")[0]
    says = [f"The death arrives as a {notice}. The supervisor quarantines {held} leases."]
    if int(revoked):
        says.append(f"It removes all {revoked} pages from the device's IOMMU domain before "
                    "waiting for the engine.")
    else:
        says.append("Nothing is revoked: the pages are reusable at once.")
    if late:
        says.append(f"The dead driver's pending {late['bytes']}-byte transfer reaches buffer 2 "
                    "and VT-d refuses it.")
        column.line(r"FW verified generation=1 check=(quiescence) backend=edu")
        says.append(f"It asks the device to read each page and sees all {probes} reads refused, "
                    "then sees the engine stop.")
        source = (f"{column.scenario}/vtd.log lines {late['lines'][0]}-{late['lines'][1]} "
                  f"(refused write) and {late['probe_lines'][0]}-{late['probe_lines'][1]} "
                  "(refused reads)")
    else:
        says.append("No refused write to buffer 2 appears anywhere in this run's VT-d trace: "
                    "the transfer is still free to land.")
        source = f"{column.scenario}/vtd.log (no fault for buffer 2)"
    return {
        "time": column.time("FW retirement generation=1 "),
        "says": says,
        "facts": [f"revoked={revoked}", f"probes_refused={probes}",
                  f"transfer pending at death: {'yes' if outstanding == '1' else 'no'}"],
        "buffers": "",
        "source": f"{column.scenario}/serial-text.log; {source}",
    }


STEP_TITLES = (
    "Driver 1 writes its data into its three DMA buffers",
    "Driver 1 starts a transfer into buffer 2 and is killed before it completes",
    "The supervisor recovers",
    "Driver 2 starts",
    "Driver 2 writes its own data into the reused buffers",
    "Moments later, the host reads the buffers again",
)


def steps(column):
    _, verify = column.buffers("verify-g2")
    survived = not verify[oracle.VICTIM]["stale"]
    _, admitted = column.buffers("admitted-g2")
    reachable = [cell["access"] for cell in admitted]
    return [
        checkpoint_step(column, "marked-g1", ["Each buffer holds generation 1's marker."]),
        checkpoint_step(column, "dying-g1",
                        ["The engine is still writing into buffer 2 when the process gets "
                         "SIGKILL."]),
        retirement_step(column),
        checkpoint_step(column, "admitted-g2",
                        ["Before it holds any lease, the device can reach: "
                         + ", ".join(access_text(access) for access in reachable) + "."]),
        checkpoint_step(column, "marked-g2", ["Buffer 2 now holds generation 2's marker."]),
        checkpoint_step(column, "verify-g2",
                        ["Buffer 2 still holds generation 2's data." if survived else
                         "The dead driver's transfer has overwritten generation 2's data in "
                         "buffer 2."]),
    ]


def render_column(column, step):
    says = "".join(f"<li>{escape(text)}</li>" for text in step["says"])
    facts = "".join(f"<li>{escape(text)}</li>" for text in step["facts"])
    return f"""
      <section class="column" aria-label="{escape(column.title)}">
        <h3>{escape(column.title)} <span>{escape(column.subtitle)}</span></h3>
        <p class="time">host time since the emulator started: {escape(step['time'])} s</p>
        <ul class="says">{says}</ul>
        <ul class="facts">{facts}</ul>
        <div class="buffers">{step['buffers']}</div>
        <p class="source">{escape(step['source'])}</p>
      </section>"""


def render_summary(column):
    measured = column.measured
    checks = column.verdict["checks"]
    passed = sum(check["passed"] for check in checks)
    meaning = ("A negative control: passing means the judge confirmed the corruption it expects."
               if column.expect == "negative-control" else
               "Passing means the judge found every reused buffer intact.")
    status = "" if column.verdict["passed"] else " (FAILED)"
    return f"""
      <section class="column" aria-label="{escape(column.title)} totals">
        <h3>{escape(column.title)}</h3>
        <ul class="facts">
          <li>crashes with a transfer pending: {measured['outstanding_at_death']} of {measured['recovery_trials']}</li>
          <li>reused buffer overwritten by the dead driver: <strong>{measured['corrupted_reuse']}</strong></li>
          <li>judge: {passed} of {len(checks)} checks passed{status}</li>
        </ul>
        <p>{escape(meaning)}</p>
        <p class="source">{escape(column.scenario)}/verdict.json; matrix.json</p>
      </section>"""


STYLE = """
:root { color-scheme: light dark; --ink: #1d1d1f; --muted: #5b5b63; --line: #d4d4da;
  --surface: #ffffff; --panel: #f4f4f6; --bad: #a3221b; --bad-bg: #fbe9e7; --good: #1f6b3a;
  --accent: #2f5fb3; font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
@media (prefers-color-scheme: dark) { :root { --ink: #ececf1; --muted: #a8a8b3; --line: #3a3a42;
  --surface: #17171b; --panel: #222228; --bad: #ff8a80; --bad-bg: #3b1715; --good: #7bd39a;
  --accent: #8fb3ff; } }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 72rem; padding: 2rem clamp(1rem, 4vw, 2.5rem);
  background: var(--surface); color: var(--ink); }
h1 { font-size: clamp(1.6rem, 4vw, 2.3rem); line-height: 1.2; margin: 0 0 .5rem; }
h2 { font-size: 1.25rem; margin: 0; }
h3 { font-size: 1.05rem; margin: 0 0 .25rem; }
h3 span { font-weight: 400; color: var(--muted); font-size: .9rem; }
p.lead { color: var(--muted); max-width: 48rem; }
.label { display: inline-block; font: 600 .75rem/1.6 ui-monospace, monospace; border: 1px solid var(--line);
  border-radius: 4px; padding: 0 .4rem; color: var(--muted); }
nav.controls { display: flex; align-items: center; gap: .75rem; margin: 1.5rem 0 1rem; flex-wrap: wrap; }
button { font: inherit; padding: .4rem .9rem; border-radius: 6px; border: 1px solid var(--line);
  background: var(--panel); color: var(--ink); cursor: pointer; }
button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
button[disabled] { opacity: .45; cursor: default; }
.dots { display: flex; gap: .35rem; }
.dots button { width: 2rem; padding: .2rem 0; font-size: .8rem; }
.dots button[aria-current="step"] { background: var(--accent); color: var(--surface); border-color: var(--accent); }
.step { border-top: 1px solid var(--line); padding-top: 1rem; }
.js .step[hidden] { display: none; }
.pair { display: grid; grid-template-columns: repeat(auto-fit, minmax(20rem, 1fr)); gap: 1.25rem; margin-top: .75rem; }
.column { background: var(--panel); border-radius: 10px; padding: 1rem 1.1rem; }
.time { color: var(--muted); font-size: .8rem; margin: 0 0 .5rem; }
ul.says { margin: 0 0 .5rem; padding-left: 1.1rem; }
ul.facts { list-style: none; padding: 0; margin: 0 0 .75rem; display: flex; flex-wrap: wrap; gap: .35rem; }
ul.facts li { font: .78rem/1.6 ui-monospace, monospace; border: 1px solid var(--line); border-radius: 4px; padding: 0 .4rem; }
.buffers { display: grid; grid-template-columns: repeat(3, 1fr); gap: .5rem; }
.buffer { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: .55rem .6rem; min-width: 0; }
.buffer.victim { border-width: 2px; border-color: var(--accent); }
.buffer.stale { background: var(--bad-bg); border-color: var(--bad); }
.buffer p { margin: 0; }
.buffer .name { font-size: .75rem; color: var(--muted); }
.buffer .content { font-weight: 600; }
.buffer .flag { color: var(--bad); font-weight: 700; font-size: .8rem; }
.buffer .access { font-size: .78rem; color: var(--muted); }
.buffer details { font-size: .72rem; margin-top: .3rem; }
.buffer code { display: block; word-break: break-all; }
.source { font-size: .72rem; color: var(--muted); word-break: break-word; margin: .4rem 0 0; }
footer { margin-top: 2rem; border-top: 1px solid var(--line); padding-top: 1rem; color: var(--muted); font-size: .9rem; }
footer code { font-size: .85rem; }
@media (forced-colors: active) { .buffer.stale { border: 3px double CanvasText; } }
"""

SCRIPT = """
document.documentElement.classList.add('js');
const steps = [...document.querySelectorAll('.step')];
const back = document.getElementById('back'), next = document.getElementById('next');
const dots = [...document.querySelectorAll('.dots button')];
const status = document.getElementById('status');
let current = 0;
function show(index) {
  current = Math.max(0, Math.min(steps.length - 1, index));
  steps.forEach((step, i) => { step.hidden = i !== current; });
  dots.forEach((dot, i) => {
    if (i === current) dot.setAttribute('aria-current', 'step'); else dot.removeAttribute('aria-current');
  });
  back.disabled = current === 0; next.disabled = current === steps.length - 1;
  status.textContent = `Step ${current + 1} of ${steps.length}`;
}
back.addEventListener('click', () => show(current - 1));
next.addEventListener('click', () => show(current + 1));
dots.forEach((dot, i) => dot.addEventListener('click', () => show(i)));
document.addEventListener('keydown', (event) => {
  if (event.target.closest('details')) return;
  if (event.key === 'ArrowRight') show(current + 1);
  if (event.key === 'ArrowLeft') show(current - 1);
});
document.querySelector('nav.controls').hidden = false;
// Open on a step named in the address, for example replay.html#step-6.
const named = /^#step-(\d+)$/.exec(location.hash);
show(named ? Number(named[1]) - 1 : 0);
"""


def render(run_root):
    columns = [Column(run_root, *spec) for spec in COLUMNS]
    per_column = [steps(column) for column in columns]
    sections = []
    for index, title in enumerate(STEP_TITLES):
        pair = "".join(render_column(column, per_column[n][index])
                       for n, column in enumerate(columns))
        sections.append(f"""
    <section class="step" id="step-{index + 1}" aria-labelledby="step-{index + 1}-title">
      <h2 id="step-{index + 1}-title">{index + 1}. {escape(title)}</h2>
      <div class="pair">{pair}</div>
    </section>""")
    summary = "".join(render_summary(column) for column in columns)
    sections.append(f"""
    <section class="step" id="step-{len(STEP_TITLES) + 1}" aria-labelledby="totals-title">
      <h2 id="totals-title">{len(STEP_TITLES) + 1}. All crashes in these two runs</h2>
      <div class="pair">{summary}</div>
    </section>""")
    dots = "".join(f'<button type="button" aria-label="Step {i + 1}">{i + 1}</button>'
                   for i in range(len(sections)))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FIREWALL X: one crash, replayed from the recorded run</title>
<style>{STYLE}</style>
</head>
<body>
<header>
  <h1>One crash, replayed from the recorded run</h1>
  <p class="lead">A driver is killed while its device is still writing into one of its DMA buffers.
    On the left, the buffers go straight to the replacement driver. On the right, FIREWALL X recovers.
    These are two separate runs of the same crash plan on QNX 8.0 in QEMU with emulated Intel VT-d,
    judged from the host. Every buffer below is the memory the host read from the paused machine.</p>
  <p><span class="label">[NATIVE-HW-EMULATED]</span> <span class="label">run {escape(RUN)}</span></p>
</header>
<nav class="controls" aria-label="Replay steps" hidden>
  <button type="button" id="back">&larr; Back</button>
  <div class="dots">{dots}</div>
  <button type="button" id="next">Next &rarr;</button>
  <span id="status" role="status" aria-live="polite"></span>
</nav>
<main>{"".join(sections)}
</main>
<footer>
  <p>Built by <code>make replay</code> from <code>evidence/native/{escape(RUN)}.tar.xz</code>.
    <code>make verify-published</code> rejudges the run and checks that this page matches the archive.
    Buffer 2 is outlined; "STALE" is decided from the bytes alone. Only the first {SHOWN_BYTES} bytes
    of each 4 KiB page are shown; the SHA-256 covers the whole page.</p>
</footer>
<script>{SCRIPT}</script>
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_root", type=Path, help=f"the unpacked {RUN} directory")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--check", action="store_true",
                        help="compare with the existing output instead of writing it")
    args = parser.parse_args(argv)
    page = render(args.run_root)
    if args.check:
        if not args.output.exists() or args.output.read_text() != page:
            print(f"replay page out of date: run make replay ({args.output})", file=sys.stderr)
            return 1
        print("replay page matches the published run")
        return 0
    args.output.write_text(page)
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
