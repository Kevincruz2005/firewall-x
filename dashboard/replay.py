"""Build docs/replay.html: recorded crashes, step by step, side by side.

    make replay           # write docs/replay.html from the published runs
    make verify-published # also checks that the committed page matches the archives

Three views, each built from published runs only:
  crash   a driver killed with DMA in flight: unsafe reuse, baseline C, FIREWALL X
  silent  revocation reports success and removes nothing: baseline C, FIREWALL X
  nic     the e1000 receiving numbered frames from the wire: unsafe reuse, FIREWALL X

Every value is read from the archives: page contents and device permissions
from the paused-machine snapshots, refused accesses from the VT-d trace, process
events from the guest console, totals from the recorded verdicts. Each column is
a separate run of the same plan. The output is deterministic, so regenerating it
must reproduce the committed file.
"""

import argparse
import hashlib
import json
import re
import sys
from html import escape
from pathlib import Path

from dashboard.timeline import describe as describe_edu
from proof import qnx_matrix_oracle as oracle
from proof import qnx_nic_oracle as nic_oracle
from proof.qnx_wire import numbers

ROOT = Path(__file__).resolve().parent.parent
RUN = "qnx-matrix-full-kvm-7b2ee5c"
NIC_RUN = "nic-full-bd95a5d"
OUTPUT = ROOT / "docs" / "replay.html"
FAULT = re.compile(r"vtd_dmar_fault sid 0x([0-9a-f]+) fault (\d+) addr 0x([0-9a-f]+) write ([01])")
TIMED = re.compile(r"\s*(\d+\.\d+) (.*)")
SHOWN_BYTES = 16
RETIREMENT = (r"FW retirement generation=1 policy=([a-z]+) outstanding=(\d) held=\d+ revoked=(\d+) "
              r"probes_refused=(\d+) reason=([a-z-]+)")

# (scenario, column title, subtitle); the run is named by the scene.
CRASH = (("a-unsafe-outstanding", "Unsafe immediate reuse", "baseline A"),
         ("c-dynamic-outstanding", "Unmap and drain", "baseline C"),
         ("crash-outstanding", "FIREWALL X", ""))
SILENT = (("c-dynamic-revoke-ineffective", "Unmap and drain", "baseline C"),
          ("revoke-ineffective", "FIREWALL X", ""))
NIC = (("nic-a-unsafe-posted", "Unsafe immediate reuse", "baseline A"),
       ("nic-crash-posted", "FIREWALL X", ""))


class Column:
    """One scenario of a published run, read with the judges' own parsers."""

    def __init__(self, run_root, scenario, title, subtitle, source=oracle.EDU_SOURCE_ID):
        self.scenario, self.title, self.subtitle, self.source = scenario, title, subtitle, source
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
            if match and int(match.group(1), 16) == source:
                self.faults.append((number, int(match.group(3), 16), match.group(4) == "1"))
        if source == oracle.EDU_SOURCE_ID and len(self.faults) != len(self.run.faults):
            raise ValueError(f"{scenario}: VT-d fault parse disagrees with the judge")
        self.verdict = json.loads((self.dir / "verdict.json").read_text())
        self.expect = json.loads((self.dir / "scenario.json").read_text())["expect"]
        matrix = Path(run_root) / "matrix.json"
        recorded = (next((item["measurements"] for item in
                          json.loads(matrix.read_text())["scenarios"] if item["id"] == scenario),
                         None) if matrix.exists() else None)
        self.measured = recorded if recorded is not None else self.verdict.get("measurements", {})

    def checkpoint_time(self, name):
        found = [time for line, time in self.times.items()
                 if line.startswith("FW_CHECKPOINT ") and f" name={name} " in line + " "]
        if len(found) != 1:
            raise ValueError(f"{self.scenario}: checkpoint {name} not found once on the console")
        return found[0]

    def time(self, prefix):
        found = [time for line, time in self.times.items() if line.startswith(prefix)]
        if not found:
            raise ValueError(f"{self.scenario}: no console line starting {prefix!r}")
        return found[0]

    def line(self, pattern):
        found = self.run.find(pattern)
        if not found:
            raise ValueError(f"{self.scenario}: no console line matching {pattern!r}")
        return found[0]

    def retirement(self):
        policy, outstanding, revoked, probes, reason = self.line(RETIREMENT)
        return {"policy": policy, "outstanding": outstanding == "1", "revoked": int(revoked),
                "probes": int(probes), "reason": reason}

    def record(self, name):
        if name not in self.run.checkpoints:
            raise ValueError(f"{self.scenario}: checkpoint {name} missing")
        return self.run.checkpoints[name]

    def buffers(self, name, flagged):
        """The pool pages at one checkpoint; flagged(index, data) names a defect or None."""
        record = self.record(name)
        cells = []
        for index in range(oracle.POOL_PAGES):
            data = record["data"][index]
            frames = numbers(data)
            content = (f"wire frame #{frames[0]}" if len(frames) == 1
                       else describe_edu(data)[1])
            cells.append({
                "index": index, "content": content, "access": record["access"][index],
                "flag": flagged(index, data), "bytes": data[:SHOWN_BYTES].hex(" "),
                "file": f"{self.scenario}/{record['pages'][index]['file']}",
                "sha256": hashlib.sha256(data).hexdigest(),
            })
        return record, cells

    def late_transfer(self, probes_expected):
        """The first crash's refused write into buffer 2, and the probe reads after it.

        None when the trace holds no refused write into buffer 2. When the run's
        own retirement line reports refused probes, the write must be followed by
        one refused read at each pool page; otherwise no read may follow it.
        Anything else stops the build.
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
        following = self.faults[last + 1:last + 1 + oracle.POOL_PAGES]
        expected = [self.run.base + index * oracle.PAGE_BYTES for index in range(oracle.POOL_PAGES)]
        reads = [address for _, address, write in following if not write]
        if probes_expected:
            if [address for _, address, _ in following] != expected or len(reads) != len(expected):
                raise ValueError(f"{self.scenario}: refused transfer is not followed by the "
                                 "three probe reads")
            probe_lines = (following[0][0], following[-1][0])
        else:
            if any(address in expected for address in reads[:1]):
                raise ValueError(f"{self.scenario}: a probe read follows the transfer but the "
                                 "retirement line reports none")
            probe_lines = None
        return {"lines": (self.faults[first][0], self.faults[last][0]),
                "bytes": (self.faults[last][1] + 4) - self.faults[first][1],
                "probe_lines": probe_lines}


def access_text(access):
    return {"-": "no mapping", "r": "read only", "rw": "read and write"}.get(access, access)


def edu_stale(name):
    """The timeline's rule: an earlier generation's data in a buffer a later one wrote."""
    owner = int(name.rsplit("-g", 1)[1])

    def flagged(index, data):
        written_by = describe_edu(data)[0]
        if written_by and written_by < owner and name.startswith(("verify-", "done-", "dying-")):
            return "STALE: written by the dead driver"
        return None
    return flagged


def never(index, data):
    return None


def render_buffers(cells, note=""):
    out = []
    for cell in cells:
        classes = ["buffer"]
        if cell["index"] == oracle.VICTIM:
            classes.append("victim")
        if cell["flag"]:
            classes.append("stale")
        flag = f'<p class="flag">{escape(cell["flag"])}</p>' if cell["flag"] else ""
        out.append(f"""
        <div class="{' '.join(classes)}">
          <p class="name">Buffer {cell['index']}</p>
          <p class="content">{escape(cell['content'])}</p>{flag}
          <p class="access">device: {escape(access_text(cell['access']))}</p>
          <details><summary>bytes</summary>
            <code>{escape(cell['bytes'])} &hellip;</code>
            <span class="source">{escape(cell['file'])}<br>sha256 {cell['sha256']}</span>
          </details>
        </div>""")
    extra = f'<p class="note">{escape(note)}</p>' if note else ""
    return f'<div class="buffers">{"".join(out)}</div>{extra}'


def checkpoint(column, name, says, flagged=never, note="", engine=True):
    record, cells = column.buffers(name, flagged)
    facts = [f"bus mastering: {'on' if record['pci']['bus_master'] else 'off'}"]
    if engine and record.get("engine_running") is not None:
        facts.insert(0, f"DMA engine: {'running' if record['engine_running'] else 'idle'}")
    return {"time": column.checkpoint_time(name), "says": says, "facts": facts,
            "buffers": render_buffers(cells, note), "cells": cells,
            "source": f"{column.scenario}/checkpoints.jsonl, checkpoint {name}"}


def text_step(column, time, says, facts, source):
    return {"time": time, "says": says, "facts": facts, "buffers": "", "cells": [],
            "source": source}


def edu_retirement(column):
    """What the supervisor did after generation 1 died, from its own lines and the VT-d trace."""
    held = column.line(r"FW quarantined generation=1 held=(\d+)")[0]
    notice = column.line(r"FW exit generation=1 pid=\d+ kind=unexpected signal=9 notice=([a-z]+)")[0]
    retired = column.retirement()
    late = column.late_transfer(retired["probes"] > 0)
    says = [f"The death arrives as a {notice}. The supervisor quarantines {held} leases."]
    sources = [f"{column.scenario}/serial-text.log"]
    after = "admitted-g2" if "admitted-g2" in column.run.checkpoints else "held"
    effective = all(access == "-" for access in
                    column.record(after)["access"][:oracle.POOL_PAGES])
    if retired["revoked"] and effective:
        says.append(f"It removes all {retired['revoked']} pages from the device's IOMMU domain "
                    "and waits for the engine.")
    elif retired["revoked"]:
        says.append(f"It asks for all {retired['revoked']} pages to be removed from the device's "
                    "IOMMU domain; the call reports success, but the host still sees them mapped "
                    f"at {after}. It waits for the engine.")
    else:
        says.append("Nothing is revoked: the pages are reusable at once.")
    if late:
        says.append(f"The dead driver's pending {late['bytes']}-byte transfer reaches buffer 2 "
                    "and VT-d refuses it.")
        sources.append(f"vtd.log lines {late['lines'][0]}-{late['lines'][1]} (refused write)")
    elif retired["revoked"]:
        says.append("No refused write to buffer 2 appears in this run's VT-d trace, although "
                    "the revoke reported success.")
        sources.append("vtd.log (no fault for buffer 2)")
    else:
        says.append("No refused write to buffer 2 appears anywhere in this run's VT-d trace: "
                    "the transfer is still free to land.")
        sources.append("vtd.log (no fault for buffer 2)")
    if retired["probes"]:
        column.line(r"FW verified generation=1 check=(quiescence) backend=edu")
        says.append(f"It asks the device to read each page and sees all {retired['probes']} reads "
                    "refused, then sees the engine stop.")
        sources.append(f"vtd.log lines {late['probe_lines'][0]}-{late['probe_lines'][1]} "
                       "(refused reads)")
    elif retired["reason"] == "none" and retired["revoked"]:
        says.append("It does not check the device's access itself (probes_refused=0) and "
                    "reuses the pages once the engine stops.")
    if retired["reason"] != "none":
        contained = column.line(r"FW contained bus_master=(on|off)")[0]
        column.line(r"FW failed_safe generation=1 held=\d+ reason=([a-z-]+)")
        says.append("Its probe reads were not refused, so the revoke did not take effect. It "
                    f"switches bus mastering {contained}, starts no replacement and holds all "
                    f"{held} leases in FAILED_SAFE.")
    return text_step(column, column.time("FW retirement generation=1 "), says,
                     [f"revoked={retired['revoked']}", f"probes_refused={retired['probes']}",
                      f"transfer pending at death: {'yes' if retired['outstanding'] else 'no'}"],
                     "; ".join(sources))


def summary_crash(column):
    measured, checks = column.measured, column.verdict["checks"]
    meaning = {"negative-control": "A negative control: passing means the judge confirmed the "
                                   "corruption it expects.",
               "baseline": "Passing means the judge found the baseline behaved as recorded.",
               }.get(column.expect, "Passing means the judge found every reused buffer intact.")
    return [f"crashes with a transfer pending: {measured['outstanding_at_death']} of "
            f"{measured['recovery_trials']}",
            f"reused buffer overwritten by the dead driver: {measured['corrupted_reuse']}",
            f"judge: {sum(c['passed'] for c in checks)} of {len(checks)} checks passed"
            f"{'' if column.verdict['passed'] else ' (FAILED)'}"], meaning


def scene_crash(root):
    columns = [Column(root, *spec) for spec in CRASH]

    def steps(column):
        _, verify = column.buffers("verify-g2", edu_stale("verify-g2"))
        survived = not verify[oracle.VICTIM]["flag"]
        _, admitted = column.buffers("admitted-g2", never)
        return [
            checkpoint(column, "marked-g1", ["Each buffer holds generation 1's marker."]),
            checkpoint(column, "dying-g1", ["The engine is still writing into buffer 2 when the "
                                            "process gets SIGKILL."]),
            edu_retirement(column),
            checkpoint(column, "admitted-g2",
                       ["Before it holds any lease, the device can reach: " +
                        ", ".join(access_text(cell["access"]) for cell in admitted) + "."]),
            checkpoint(column, "marked-g2", ["Buffer 2 now holds generation 2's marker."]),
            checkpoint(column, "verify-g2",
                       ["Buffer 2 still holds generation 2's data." if survived else
                        "The dead driver's transfer has overwritten generation 2's data in "
                        "buffer 2."], edu_stale("verify-g2")),
        ]
    return {
        "key": "crash", "run": RUN, "columns": columns, "steps": [steps(c) for c in columns],
        "title": "A driver killed with DMA in flight",
        "lead": "A driver is killed while its device is still writing into one of its DMA "
                "buffers. Unsafe reuse hands the buffers straight to the replacement. Baseline C "
                "unmaps and drains, and ties FIREWALL X when every mechanism works.",
        "titles": ("Driver 1 writes its data into its three DMA buffers",
                   "Driver 1 starts a transfer into buffer 2 and is killed before it completes",
                   "The supervisor recovers",
                   "Driver 2 starts",
                   "Driver 2 writes its own data into the reused buffers",
                   "Moments later, the host reads the buffers again"),
        "summary": summary_crash, "totals_extra": "; matrix.json",
        "summary_title": "All crashes in these runs",
    }


def scene_silent(root):
    columns = [Column(root, *spec) for spec in SILENT]
    baseline, firewall = columns
    reachable = baseline.measured["generations_with_pool_reachable_before_grant"]
    if reachable != baseline.measured["recovery_trials"]:
        raise ValueError("baseline C no longer hands out reachable buffers in every recovery")
    status = firewall.line(r"FW_STATUS (phase=failed-safe .*)")[0]

    def after(column, name, says_baseline):
        if column is baseline:
            record, cells = column.buffers(name, never)
            access = ", ".join(access_text(cell["access"]) for cell in cells)

            def reachable(index, data):
                # Decided from the host's reading of the device's page table and command register.
                if record["access"][index] == "rw" and record["pci"]["bus_master"]:
                    return "STILL REACHABLE: the device can write here"
                return None
            return checkpoint(column, name, [says_baseline.format(access=access)], reachable)
        held, cells = column.buffers("held", never)
        bus = "off" if not held["pci"]["bus_master"] else "on"
        if any(recorded.endswith("-g2") for recorded in column.run.order):
            raise ValueError(f"{column.scenario}: a second driver generation was recorded")
        first = ["No replacement is started. Every lease stays held."] if name == "admitted-g2" else \
            ["There is no driver 2: the supervisor never started one, so the held state below "
             "is unchanged."]
        return checkpoint(column, "held",
                          first + [f"/dev/firewall-status: {status}"],
                          note=f"The device's mapping is still there, because the revoke did not "
                               f"take effect; bus mastering is {bus}, read by the host from the "
                               "device's command register, so the device cannot use it.")

    def steps(column):
        if not column.record("dying-g1")["engine_running"]:
            raise ValueError(f"{column.scenario}: the engine was idle when driver 1 died")
        return [
            checkpoint(column, "dying-g1", ["The engine is still writing into buffer 2 when the "
                                            "process gets SIGKILL."]),
            edu_retirement(column),
            after(column, "admitted-g2", "Driver 2 starts while the device can still reach "
                                         "every buffer: {access}."),
            after(column, "marked-g2", "Driver 2 writes its data into buffers the device can "
                                       "still read and write: {access}."),
        ]
    return {
        "key": "silent", "run": RUN, "columns": columns, "steps": [steps(c) for c in columns],
        "title": "Revocation reports success and removes nothing",
        "lead": "A synthetic injection makes the revoke call report success while the device "
                "keeps its access. Baseline C trusts the call; FIREWALL X checks the device.",
        "titles": ("Driver 1 starts a transfer into buffer 2 and is killed",
                   "The supervisor recovers",
                   "After recovery",
                   "The next driver's data"),
        "summary": summary_silent, "totals_extra": "; matrix.json",
        "summary_title": "All recoveries in these runs",
    }


def summary_silent(column):
    checks = column.verdict["checks"]
    judged = (f"judge: {sum(c['passed'] for c in checks)} of {len(checks)} checks passed"
              f"{'' if column.verdict['passed'] else ' (FAILED)'}")
    if column.expect == "baseline":
        m = column.measured
        return ([f"recoveries that handed out buffers the device could still reach: "
                 f"{m['generations_with_pool_reachable_before_grant']} of {m['recovery_trials']}",
                 judged], "Passing means the judge found the baseline behaved as recorded.")
    return ([f"hold reason: {column.line(r'FW failed_safe generation=1 held=\d+ reason=([a-z-]+)')[0]}",
             judged], "Passing means the judge confirmed the hold, with bus mastering off.")


def scene_nic(root):
    columns = [Column(root, *spec, source=nic_oracle.E1000_SOURCE_ID) for spec in NIC]

    def overwritten(column, generation):
        marked = column.record(f"marked-g{generation}")

        def flagged(index, data):
            frames = numbers(data)
            if data != marked["data"][index] and frames:
                return f"OVERWRITTEN by wire frame #{frames[0]}"
            return None
        return flagged

    def recovery(column):
        retired = column.retirement()
        notice = column.line(r"FW exit generation=1 pid=\d+ kind=unexpected signal=9 "
                             r"notice=([a-z]+)")[0]
        held = column.line(r"FW quarantined generation=1 held=(\d+)")[0]
        says = [f"The death arrives as a {notice}. The supervisor quarantines {held} leases."]
        if any(write for _, _, write in column.faults):
            raise ValueError(f"{column.scenario}: the card has refused writes; the text says none")
        if retired["revoked"]:
            column.line(r"FW verified generation=1 check=(revocation) backend=e1000")
            column.line(r"FW verified generation=1 check=(quiescence) backend=e1000")
            refused = nic_oracle.read_faults(column.run)
            if retired["probes"] != oracle.POOL_PAGES or min(refused) < 1:
                raise ValueError(f"{column.scenario}: probe reads were not all refused")
            counts = ", ".join(f"buffer {index}: {count}" for index, count in enumerate(refused))
            says += [f"It removes all {retired['revoked']} pages from the card's IOMMU domain and "
                     "stops the receiver.",
                     f"It asks the card to read each page and sees all {retired['probes']} reads "
                     f"refused (refused reads over the whole run, {counts}).",
                     "No frame from the wire reaches the IOMMU: stopping the receiver already "
                     "protects the pages."]
        else:
            says.append("Nothing is revoked and the receiver keeps running: the pages are "
                        "reusable at once.")
        return text_step(column, column.time("FW retirement generation=1 "), says,
                         [f"revoked={retired['revoked']}", f"probes_refused={retired['probes']}"],
                         f"{column.scenario}/serial-text.log; vtd.log")

    def steps(column):
        if column.line(r"FW_DRV posted generation=1 slot=(\d+)")[0] != str(oracle.VICTIM):
            raise ValueError(f"{column.scenario}: driver 1 did not post into buffer 2")
        _, verify = column.buffers("verify-g2", overwritten(column, 2))
        hit = numbers(column.record("verify-g2")["data"][oracle.VICTIM]) if verify[oracle.VICTIM]["flag"] else []
        final = max(int(name.rsplit("-g", 1)[1]) for name in column.run.order
                    if name.startswith("received-g"))
        # The e1000 judge reads the final receive from slot 1.
        got = numbers(column.record(f"received-g{final}")["data"][1])
        if len(got) != 1:
            raise ValueError(f"{column.scenario}: the final receive holds no single frame")
        return [
            checkpoint(column, "dying-g1", ["Driver 1 has posted a receive into buffer 2 and is "
                                            "killed. The host keeps sending numbered frames."],
                       engine=False),
            recovery(column),
            checkpoint(column, "marked-g2", ["Driver 2 writes its marker into every buffer."],
                       engine=False),
            checkpoint(column, "verify-g2",
                       [f"Frame #{hit[0]} from the wire has overwritten driver 2's data in buffer 2."
                        if hit else "Buffer 2 still holds driver 2's data."],
                       overwritten(column, 2), engine=False),
            checkpoint(column, f"received-g{final}",
                       [f"The last driver posts a receive and gets a live frame from the host: "
                        f"#{got[0]}."],
                       engine=False),
        ]
    return {
        "key": "nic", "run": NIC_RUN, "columns": columns, "steps": [steps(c) for c in columns],
        "title": "A network card receiving from the wire",
        "lead": "QEMU's e1000 network card keeps receiving after its driver dies. The host sends a "
                "numbered frame every 0.4 seconds, so any frame found in memory can be named.",
        "titles": ("Driver 1 is killed with a receive posted",
                   "The supervisor recovers",
                   "Driver 2 marks the reused buffers",
                   "Moments later, the host reads the buffers again",
                   "The device still works"),
        "summary": summary_nic,
        "summary_title": "All crashes in these runs",
    }


def summary_nic(column):
    m, checks = column.verdict["measurements"], column.verdict["checks"]
    return ([f"reused buffers overwritten by a frame from the wire: {m['markers_overwritten']} "
             f"of {m['trials']} crashes",
             f"frames the host sent: {m['frames_sent']}",
             f"judge: {sum(c['passed'] for c in checks)} of {len(checks)} checks passed"
             f"{'' if column.verdict['passed'] else ' (FAILED)'}"],
            "A negative control: passing means the judge confirmed the overwrites it expects."
            if column.expect == "negative-control" else
            "Passing means the judge found every reused buffer intact.")


def render_column(column, step):
    says = "".join(f"<li>{escape(text)}</li>" for text in step["says"])
    facts = "".join(f"<li>{escape(text)}</li>" for text in step["facts"])
    subtitle = f" <span>{escape(column.subtitle)}</span>" if column.subtitle else ""
    return f"""
      <section class="column" aria-label="{escape(column.title)}">
        <h4>{escape(column.title)}{subtitle}</h4>
        <p class="time">host time since the emulator started: {escape(step['time'])} s</p>
        <ul class="says">{says}</ul>
        <ul class="facts">{facts}</ul>
        {step['buffers']}
        <p class="source">{escape(step['source'])}</p>
      </section>"""


def render_scene(scene, number):
    key, columns = scene["key"], scene["columns"]
    if len(scene["titles"]) != len(scene["steps"][0]):
        raise ValueError(f"{key}: step titles and steps disagree")
    sections = []
    for index, title in enumerate(scene["titles"]):
        pair = "".join(render_column(column, scene["steps"][n][index])
                       for n, column in enumerate(columns))
        sections.append(f"""
      <section class="step" id="{key}-step-{index + 1}" aria-labelledby="{key}-{index + 1}-title">
        <h3 id="{key}-{index + 1}-title">{index + 1}. {escape(title)}</h3>
        <div class="pair cols-{len(columns)}">{pair}</div>
      </section>""")
    totals = []
    for column in columns:
        facts, meaning = scene["summary"](column)
        items = "".join(f"<li>{escape(fact)}</li>" for fact in facts)
        totals.append(f"""
      <section class="column" aria-label="{escape(column.title)} totals">
        <h4>{escape(column.title)}</h4>
        <ul class="facts">{items}</ul>
        <p>{escape(meaning)}</p>
        <p class="source">{escape(column.scenario)}/verdict.json{scene.get("totals_extra", "")}</p>
      </section>""")
    last = len(scene["titles"]) + 1
    sections.append(f"""
      <section class="step" id="{key}-step-{last}" aria-labelledby="{key}-{last}-title">
        <h3 id="{key}-{last}-title">{last}. {escape(scene['summary_title'])}</h3>
        <div class="pair cols-{len(columns)}">{"".join(totals)}</div>
      </section>""")
    dots = "".join(f'<button type="button" aria-label="Step {i + 1}">{i + 1}</button>'
                   for i in range(len(sections)))
    return f"""
  <section class="scene" id="{key}" data-scene="{key}" aria-labelledby="{key}-title">
    <h2 id="{key}-title">{number}. {escape(scene['title'])}</h2>
    <p class="lead">{escape(scene['lead'])}</p>
    <p><span class="label">[NATIVE-HW-EMULATED]</span> <span class="label">run {escape(scene['run'])}</span></p>
    <nav class="controls" aria-label="{escape(scene['title'])} steps" hidden>
      <button type="button" class="back">&larr; Back</button>
      <div class="dots">{dots}</div>
      <button type="button" class="next">Next &rarr;</button>
      <span class="status" role="status" aria-live="polite"></span>
    </nav>{"".join(sections)}
  </section>"""


STYLE = """
:root { color-scheme: light dark; --ink: #1d1d1f; --muted: #5b5b63; --line: #d4d4da;
  --surface: #ffffff; --panel: #f4f4f6; --bad: #a3221b; --bad-bg: #fbe9e7;
  --accent: #2f5fb3; font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
@media (prefers-color-scheme: dark) { :root { --ink: #ececf1; --muted: #a8a8b3; --line: #3a3a42;
  --surface: #17171b; --panel: #222228; --bad: #ff8a80; --bad-bg: #3b1715; --accent: #8fb3ff; } }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 96rem; padding: 2rem clamp(1rem, 3vw, 2.5rem);
  background: var(--surface); color: var(--ink); }
h1 { font-size: clamp(1.6rem, 4vw, 2.3rem); line-height: 1.2; margin: 0 0 .5rem; }
h2 { font-size: 1.4rem; margin: 0 0 .25rem; }
h3 { font-size: 1.15rem; margin: 0; }
h4 { font-size: 1rem; margin: 0 0 .25rem; }
h4 span { font-weight: 400; color: var(--muted); font-size: .88rem; }
p.lead { color: var(--muted); max-width: 52rem; margin: .25rem 0 .5rem; }
.label { display: inline-block; font: 600 .75rem/1.6 ui-monospace, monospace; border: 1px solid var(--line);
  border-radius: 4px; padding: 0 .4rem; color: var(--muted); }
nav.scenes { display: flex; gap: .5rem; flex-wrap: wrap; margin: 1.25rem 0 .5rem; }
nav.scenes button[aria-current="true"] { background: var(--accent); color: var(--surface); border-color: var(--accent); }
nav.controls { display: flex; align-items: center; gap: .75rem; margin: 1rem 0; flex-wrap: wrap; }
button { font: inherit; padding: .4rem .9rem; border-radius: 6px; border: 1px solid var(--line);
  background: var(--panel); color: var(--ink); cursor: pointer; }
button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
button[disabled] { opacity: .45; cursor: default; }
.dots { display: flex; gap: .35rem; }
.dots button { width: 2rem; padding: .2rem 0; font-size: .8rem; }
.dots button[aria-current="step"] { background: var(--accent); color: var(--surface); border-color: var(--accent); }
.scene { border-top: 2px solid var(--line); padding-top: 1.25rem; margin-top: 1.25rem; }
.step { padding-top: .75rem; }
.js .step[hidden], .js .scene[hidden] { display: none; }
.pair { display: grid; gap: 1rem; margin-top: .75rem; grid-template-columns: 1fr; }
@media (min-width: 60rem) { .pair.cols-2 { grid-template-columns: 1fr 1fr; } }
@media (min-width: 80rem) { .pair.cols-3 { grid-template-columns: 1fr 1fr 1fr; } }
@media (min-width: 60rem) and (max-width: 79.99rem) { .pair.cols-3 { grid-template-columns: 1fr 1fr; } }
.column { background: var(--panel); border-radius: 10px; padding: .9rem 1rem; min-width: 0; }
.time { color: var(--muted); font-size: .78rem; margin: 0 0 .4rem; }
ul.says { margin: 0 0 .5rem; padding-left: 1.1rem; }
ul.facts { list-style: none; padding: 0; margin: 0 0 .6rem; display: flex; flex-wrap: wrap; gap: .35rem; }
ul.facts li { font: .76rem/1.6 ui-monospace, monospace; border: 1px solid var(--line); border-radius: 4px; padding: 0 .4rem; }
.buffers { display: grid; grid-template-columns: repeat(3, 1fr); gap: .45rem; }
.buffer { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: .5rem .55rem; min-width: 0; }
.buffer.victim { border-width: 2px; border-color: var(--accent); }
.buffer.stale { background: var(--bad-bg); border-color: var(--bad); }
.buffer p { margin: 0; }
.buffer .name { font-size: .72rem; color: var(--muted); }
.buffer .content { font-weight: 600; overflow-wrap: anywhere; }
.buffer .flag { color: var(--bad); font-weight: 700; font-size: .78rem; }
.buffer .access { font-size: .76rem; color: var(--muted); }
.buffer details { font-size: .7rem; margin-top: .3rem; }
.buffer code { display: block; word-break: break-all; }
p.note { font-size: .85rem; margin: .5rem 0 0; }
.source { font-size: .7rem; color: var(--muted); word-break: break-word; margin: .4rem 0 0; }
footer { margin-top: 2rem; border-top: 1px solid var(--line); padding-top: 1rem; color: var(--muted); font-size: .9rem; }
footer code { font-size: .85rem; }
@media (forced-colors: active) { .buffer.stale { border: 3px double CanvasText; } }
"""

SCRIPT = """
document.documentElement.classList.add('js');
const scenes = [...document.querySelectorAll('.scene')];
const tabs = [...document.querySelectorAll('nav.scenes button')];
const state = new Map();
function showStep(scene, index) {
  const steps = [...scene.querySelectorAll('.step')];
  const current = Math.max(0, Math.min(steps.length - 1, index));
  state.set(scene, current);
  steps.forEach((step, i) => { step.hidden = i !== current; });
  scene.querySelectorAll('.dots button').forEach((dot, i) => {
    if (i === current) dot.setAttribute('aria-current', 'step'); else dot.removeAttribute('aria-current');
  });
  scene.querySelector('.back').disabled = current === 0;
  scene.querySelector('.next').disabled = current === steps.length - 1;
  scene.querySelector('.status').textContent = `Step ${current + 1} of ${steps.length}`;
}
function showScene(key) {
  scenes.forEach((scene) => { scene.hidden = scene.dataset.scene !== key; });
  tabs.forEach((tab) => tab.setAttribute('aria-current', String(tab.dataset.scene === key)));
}
scenes.forEach((scene) => {
  scene.querySelector('nav.controls').hidden = false;
  scene.querySelector('.back').addEventListener('click', () => showStep(scene, state.get(scene) - 1));
  scene.querySelector('.next').addEventListener('click', () => showStep(scene, state.get(scene) + 1));
  scene.querySelectorAll('.dots button').forEach((dot, i) => dot.addEventListener('click', () => showStep(scene, i)));
  showStep(scene, 0);
});
tabs.forEach((tab) => tab.addEventListener('click', () => showScene(tab.dataset.scene)));
document.querySelector('nav.scenes').hidden = false;
document.addEventListener('keydown', (event) => {
  if (event.target.closest('details')) return;
  const scene = scenes.find((s) => !s.hidden);
  if (event.key === 'ArrowRight') showStep(scene, state.get(scene) + 1);
  if (event.key === 'ArrowLeft') showStep(scene, state.get(scene) - 1);
});
// Open on a view and step named in the address: #nic-4, #silent-2, #crash-6 (#step-6 means crash).
function openFromAddress() {
  const named = /^#(?:(crash|silent|nic)-|step-)(\\d+)$/.exec(location.hash);
  const key = named && named[1] ? named[1] : 'crash';
  showScene(key);
  if (named) showStep(scenes.find((s) => s.dataset.scene === key), Number(named[2]) - 1);
}
window.addEventListener('hashchange', openFromAddress);
openFromAddress();
"""


def render(run_root, nic_root):
    scenes = [scene_crash(run_root), scene_silent(run_root), scene_nic(nic_root)]
    tabs = "".join(f'<button type="button" data-scene="{s["key"]}">{escape(s["title"])}</button>'
                   for s in scenes)
    body = "".join(render_scene(scene, n) for n, scene in enumerate(scenes, start=1))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FIREWALL X: recorded crashes, replayed</title>
<style>{STYLE}</style>
</head>
<body>
<header>
  <h1>Recorded crashes, replayed step by step</h1>
  <p class="lead">QNX 8.0 in QEMU with emulated Intel VT-d, judged from the host. Each column is a
    separate run of the same plan. Every buffer below is the memory the host read from the paused
    machine; every sentence is read from that run's logs.</p>
</header>
<nav class="scenes" aria-label="Views" hidden>{tabs}</nav>
<main>{body}
</main>
<footer>
  <p>Built by <code>make replay</code> from <code>evidence/native/{escape(RUN)}.tar.xz</code> and
    <code>evidence/native/{escape(NIC_RUN)}.tar.xz</code>. <code>make verify-published</code> rejudges
    the full run and checks that this page matches both archives. Buffer 2 is outlined. "STALE" and
    "OVERWRITTEN" are decided from the bytes alone; "STILL REACHABLE" from the device's IOMMU
    mapping and command register, both read by the host. Only the first {SHOWN_BYTES} bytes of each 4 KiB
    page are shown; the SHA-256 covers the whole page.</p>
</footer>
<script>{SCRIPT}</script>
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_root", type=Path, help=f"the unpacked {RUN} directory")
    parser.add_argument("nic_root", type=Path, help=f"the unpacked {NIC_RUN} directory")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--check", action="store_true",
                        help="compare with the existing output instead of writing it")
    args = parser.parse_args(argv)
    page = render(args.run_root, args.nic_root)
    if args.check:
        if not args.output.exists() or args.output.read_text() != page:
            print(f"replay page out of date: run make replay ({args.output})", file=sys.stderr)
            return 1
        print("replay page matches the published runs")
        return 0
    args.output.write_text(page)
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
