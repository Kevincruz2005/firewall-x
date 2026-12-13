"""Build docs/replay.html: recorded crashes, step by step, side by side.

    make replay           # write docs/replay.html from the published runs
    make verify-published # also checks that the committed page matches the archives

Six views, each built from published runs only:
  crash   a driver killed with DMA in flight: unsafe reuse, baseline C, FIREWALL X
  silent  revocation reports success and removes nothing: baseline C, FIREWALL X
  nic     the e1000 receiving numbered frames from the wire: unsafe reuse, FIREWALL X
  dropin  the unmodified NuttX EDU driver killed in DMA: alone, and with the guardian
  leased  a driver with leased pages that stops answering and keeps writing
  policy  direct device operations tried under the QNX security policy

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
from proof import qnx_dropin_oracle as dropin_oracle
from proof import qnx_leased_oracle as leased_oracle
from proof import qnx_matrix_oracle as oracle
from proof import qnx_nic_oracle as nic_oracle
from proof import qnx_secpol_oracle as secpol_oracle
from proof.qnx_wire import numbers

ROOT = Path(__file__).resolve().parent.parent
RUN = "qnx-matrix-full-kvm-4a446ea"
NIC_RUN = "nic-full-4a446ea"
DROPIN_RUN = "dropin-4a446ea"
LEASED_RUN = "leased-4a446ea"
SECPOL_RUN = "secpol-4a446ea"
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
DROPIN = (("unguarded-01", "The driver alone", "first of 3 runs"),
          ("guarded-01", "With fw-qnx-guardian", "first of 10 runs"))
LEASED = ("leased-stuck-revoked", "FIREWALL X", "leased pages")
LEASED_CRASH = "leased-crash-outstanding"
PROBE = "secpol-device-probe"
# The scenarios each page view reads, by run; used by the tests and the make targets.
SHOWN = {
    DROPIN_RUN: [scenario for scenario, *_ in DROPIN],
    LEASED_RUN: [LEASED[0], LEASED_CRASH],
    SECPOL_RUN: [PROBE, "crash-outstanding"],
}


def timeline(directory):
    """The first host time of each console line, from the run's timeline.log."""
    times = {}
    for line in (Path(directory) / "timeline.log").read_text("ascii", "replace").splitlines():
        match = TIMED.fullmatch(line)
        if match:
            times.setdefault(match.group(2), match.group(1))
    return times


class Timed:
    """Console times of one scenario directory."""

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


class Column(Timed):
    """One scenario of a published run, read with the judges' own parsers."""

    def __init__(self, run_root, scenario, title, subtitle, source=oracle.EDU_SOURCE_ID):
        self.scenario, self.title, self.subtitle, self.source = scenario, title, subtitle, source
        self.dir = Path(run_root) / scenario
        self.run = oracle.Run(self.dir)
        self.times = timeline(self.dir)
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


def strip(hex_bytes):
    """The shown bytes as a row of cells, darker for larger values; decorative, the text is below."""
    cells = "".join(f'<i style="opacity:{0.08 + 0.92 * int(b, 16) / 255:.2f}"></i>'
                    for b in hex_bytes.split())
    return f'<div class="strip" aria-hidden="true">{cells}</div>'


def render_buffers(cells, note="", outlined=oracle.VICTIM):
    out = []
    for cell in cells:
        classes = ["buffer"]
        if cell["index"] == outlined:
            classes.append("victim")
        if cell["flag"]:
            classes.append("stale")
        flag = f'<p class="flag">{escape(cell["flag"])}</p>' if cell["flag"] else ""
        access = (f'\n          <p class="access">device: {escape(access_text(cell["access"]))}</p>'
                  if "access" in cell else "")
        out.append(f"""
        <div class="{' '.join(classes)}">
          <p class="name">{escape(cell.get('name', f"Buffer {cell['index']}"))}</p>
          <p class="content">{escape(cell['content'])}</p>{flag}{access}
          {strip(cell['bytes'])}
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
        "key": "crash", "tab": "Crash with DMA in flight", "run": RUN, "columns": columns, "steps": [steps(c) for c in columns],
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
        "key": "silent", "tab": "Revoke that silently fails", "run": RUN, "columns": columns, "steps": [steps(c) for c in columns],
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
        "key": "nic", "tab": "Network card", "run": NIC_RUN, "columns": columns, "steps": [steps(c) for c in columns],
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


def context_text(context):
    """The device's VT-d context entry as the host read it."""
    if not context.get("present"):
        return "VT-d context entry: not present"
    if context.get("translation_type") == oracle.PASS_THROUGH or not context.get("translation_enabled"):
        return f"VT-d: pass-through, translation off (domain {context.get('domain_id')})"
    return f"VT-d: translated (domain {context.get('domain_id')})"


class DropinColumn(Timed):
    """One drop-in run, read with the drop-in judge's parser."""

    def __init__(self, run_root, scenario, title, subtitle):
        self.scenario, self.title, self.subtitle = scenario, title, subtitle
        self.dir = Path(run_root) / scenario
        self.run = dropin_oracle.Run(self.dir)
        self.times = timeline(self.dir)
        self.verdict = json.loads((self.dir / "verdict.json").read_text())
        if self.verdict["mode"] != self.run.mode or not self.verdict["passed"]:
            raise ValueError(f"{scenario}: the recorded verdict is not a passing {self.run.mode} run")
        summary = json.loads((Path(run_root) / "summary.json").read_text())
        self.summary = summary[self.run.mode]
        self.expect = self.run.mode

    def line(self, pattern):
        found = self.run.find(pattern)
        if not found:
            raise ValueError(f"{self.scenario}: no console line matching {pattern!r}")
        return found[0]


def dropin_content(data):
    marker = bytes([dropin_oracle.MARKER]) * dropin_oracle.PAGE
    if data == marker:
        return "marker 0xd1 in every byte"
    if data == dropin_oracle.driver_block() + marker[dropin_oracle.BLOCK:]:
        return "the driver's 2048-byte block, then the marker"
    if not any(data):
        return "zeros"
    return "other data"


def dropin_checkpoint(column, name, says, landed_flag=False):
    record = column.run.checkpoints[name]
    pci = dropin_oracle.function(record)
    if not pci:
        raise ValueError(f"{column.scenario}: {name} is not the EDU function")
    cells = []
    for index, (page, data) in enumerate(zip(record["pages"], record["data"])):
        content = dropin_content(data)
        flag = ("WRITTEN after the driver died" if landed_flag and index == 0
                and content.startswith("the driver's") else None)
        cells.append({"index": index, "content": content, "flag": flag,
                      "name": f"{'Destination ' if index == 0 else 'Page '}0x{page['address']:x}",
                      "bytes": data[:SHOWN_BYTES].hex(" "),
                      "file": f"{column.scenario}/{page['file']}",
                      "sha256": hashlib.sha256(data).hexdigest()})
    facts = [f"DMA engine: {'running' if record['engine_running'] else 'idle'}",
             f"bus mastering: {'on' if pci['bus_master'] else 'off'}",
             context_text(record["context"])]
    return {"time": column.checkpoint_time(name), "says": says, "facts": facts,
            "buffers": render_buffers(cells, outlined=0), "cells": cells,
            "source": f"{column.scenario}/checkpoints.jsonl, checkpoint {name}"}


def scene_dropin(root):
    columns = [DropinColumn(root, *spec) for spec in DROPIN]

    def steps(column):
        slot, destination = column.line(r"FW_NX dying point=dma-to-memory slot=(\d) dest=0x([0-9a-f]+)")
        status = column.line(r"FW_TEST owner_exit=(\d+)")[0]
        if column.run.mode == "guarded":
            attempts, write_us, before, after = column.line(
                r"FW_GUARD cleared attempts=(\d+) attach_us=\d+ write_us=(\d+) "
                r"command_before=(0x[0-9a-f]+) command_after=(0x[0-9a-f]+) .*")
            ended = column.line(r"FW_GUARD owner_ended pid=\d+ status=(\d+) .*")[0]
            reaction = text_step(
                column, column.time("FW_GUARD cleared "),
                [f"The guardian is told the driver ended (status {ended}). It takes the device "
                 f"from pci-server and clears bus mastering: command register {before} to {after}.",
                 f"By its own log the register was written {write_us} µs after it was told "
                 f"({attempts} attempt). The transfer is still due: EDU writes 100 ms of emulated "
                 "time after it starts."],
                [f"command {before} → {after}", f"write_us={write_us}"],
                f"{column.scenario}/serial-text.log (the guardian's log; descriptive, not judged)")
        else:
            if column.run.find(r"FW_GUARD .*"):
                raise ValueError(f"{column.scenario}: a guardian ran in the unguarded run")
            reaction = text_step(
                column, column.time("FW_TEST owner_exit="),
                [f"The driver exits with status {status} (SIGKILL). Nothing watches it, so "
                 "nothing touches the device."],
                [f"owner_exit={status}"], f"{column.scenario}/serial-text.log")
        dead = column.run.checkpoints["owner-dead"]
        if (context_text(column.run.checkpoints["dying"]["context"]).startswith("VT-d: translated")
                is not True or "pass-through" not in context_text(dead["context"])):
            raise ValueError(f"{column.scenario}: the context did not go from translated to pass-through")
        bus = dropin_oracle.function(dead)["bus_master"]
        landed = column.verdict["measurements"]["page_after"] == "driver-data"
        return [
            dropin_checkpoint(column, "dying",
                              [f"The unmodified NuttX driver has started a transfer from the device "
                               f"into its page at 0x{destination} and is waiting for it.",
                               "The adaptation layer fills that page with the marker 0xd1, the host "
                               "looks, and the driver is killed with SIGKILL."]),
            reaction,
            dropin_checkpoint(column, "owner-dead",
                              ["The host looks just after the death. The transfer is still pending, "
                               "and the device's VT-d context has gone from translated to pass-through: "
                               "the IOMMU no longer stops anything here. " +
                               ("Bus mastering is off, so the device cannot write."
                                if not bus else "Bus mastering is still on.")]),
            dropin_checkpoint(column, "owner-after",
                              ["One second later the transfer has finished. " +
                               ("The dead driver's data has landed in its page."
                                if landed else "The page still holds the marker: nothing was written.")],
                              landed_flag=True),
        ]
    return {
        "key": "dropin", "tab": "Unmodified driver + guardian", "run": DROPIN_RUN, "columns": columns, "steps": [steps(c) for c in columns],
        "title": "An unmodified driver, with and without the guardian",
        "lead": "Apache NuttX's EDU driver, unchanged and checked by hash, owns its device and its "
                "own SMMUMAN domain with no FIREWALL X supervisor. It is killed while a transfer "
                "into its page is pending. The only protection tried is fw-qnx-guardian clearing "
                "bus mastering when the driver dies.",
        "titles": ("The driver is killed with a transfer into its page pending",
                   "Just after the death",
                   "The host looks at the device",
                   "One second later"),
        "summary": summary_dropin, "totals_extra": f"; {DROPIN_RUN}/summary.json",
        "summary_title": "All runs of each mode",
    }


def summary_dropin(column):
    s, checks = column.summary, column.verdict["checks"]
    other = "unguarded" if column.run.mode == "guarded" else "guarded"
    outcome = ("the page still held the marker after the transfer resolved"
               if column.run.mode == "guarded" else "the driver's data landed after the death")
    return ([f"runs that passed: {s['passed']} of {s['runs']} ({outcome})",
             f"runs that fail when judged as {other}: {s[f'rejected_when_judged_as_{other}']} of "
             f"{s['runs']}",
             f"this run's judge: {sum(c['passed'] for c in checks)} of {len(checks)} checks passed"],
            "Each run is judged from the host's own reads; judging it as the other mode must fail.")


def leased_counter_bytes(record):
    return record["data"][oracle.VICTIM][leased_oracle.COUNTER].hex(" ")


def leased_content(column, name):
    """describe_edu, plus the stuck driver's 8 bytes after the 64-byte marker."""
    record = column.record(name)
    generation = int(name.rsplit("-g", 1)[1]) if "-g" in name else 1

    def content(index, data):
        expected = oracle.page(generation, index)
        if data == expected:
            return None
        if (data[:leased_oracle.COUNTER.start] == expected[:leased_oracle.COUNTER.start] and
                data[leased_oracle.COUNTER.stop:] == expected[leased_oracle.COUNTER.stop:]):
            return f"g{generation} marker {index}, bytes 64-71 rewritten by the driver"
        return None
    record_, cells = column.buffers(name, never)
    for cell in cells:
        replaced = content(cell["index"], record["data"][cell["index"]])
        if replaced:
            cell["content"] = replaced
    return record_, cells


def leased_checkpoint(column, name, says, note=""):
    record, cells = leased_content(column, name)
    facts = [f"bytes 64-71 of buffer 2: {leased_counter_bytes(record)}",
             f"bus mastering: {'on' if record['pci']['bus_master'] else 'off'}"]
    return {"time": column.checkpoint_time(name), "says": says, "facts": facts,
            "buffers": render_buffers(cells, note), "cells": cells,
            "source": f"{column.scenario}/checkpoints.jsonl, checkpoint {name}"}


def scene_leased(root):
    column = Column(root, *LEASED)
    crash = Column(root, LEASED_CRASH, "FIREWALL X", "leased pages, crash with DMA in flight")
    copies = column.verdict["measurements"]["mapping_used"]["1"]
    silent = column.line(r"FW deadline generation=1 silent_ms=(\d+)")[0]
    revoked = column.line(r"FW cpu_revoked generation=1 pid=\d+ rc=(\d+) handles_deleted=\d+ "
                          r"when=deadline")[0]
    signal = column.line(r"FW exit generation=1 pid=\d+ kind=unexpected signal=(\d+) notice=[a-z]+")[0]
    retired = column.retirement()
    a, b = column.record("writing-a-g1"), column.record("writing-b-g1")
    ra, rb = column.record("revoked-a"), column.record("revoked-b")
    if a["data"][oracle.VICTIM] == b["data"][oracle.VICTIM]:
        raise ValueError("leased: the driver was not seen writing")
    if ra["data"] != rb["data"]:
        raise ValueError("leased: the pages changed after the revoke")
    if any(column.record(name).get("engine_running") is not False for name in column.run.order):
        raise ValueError("leased: the DMA engine was not idle at every checkpoint")
    if not column.verdict["passed"] or not crash.verdict["passed"]:
        raise ValueError("leased: a published leased verdict failed")
    steps = [
        leased_checkpoint(column, "marked-g1",
                          ["Driver 1 maps its three leased pages and writes its marker into each "
                           "one directly, through its own mapping.",
                           f"Copies through the supervisor in this generation: "
                           f"{copies['copies_written']} written, {copies['copies_read']} read."]),
        leased_checkpoint(column, "writing-b-g1",
                          ["The driver stops answering the supervisor but keeps writing bytes 64-71 "
                           "of buffer 2 through its mapping. The host looks twice and sees them change: "
                           f"{leased_counter_bytes(a)} at its first look, "
                           f"{leased_counter_bytes(b)} at the second."]),
        text_step(column, column.time("FW deadline generation=1 "),
                  [f"After {silent} ms of silence the supervisor revokes the driver's CPU mapping "
                   "of its pages (shm_revoke) while the driver is still alive.",
                   "A test gate then holds the supervisor until the host has looked twice."],
                  [f"silent_ms={silent}", f"cpu_revoked rc={revoked} when=deadline"],
                  f"{column.scenario}/serial-text.log"),
        leased_checkpoint(column, "revoked-b",
                          ["The host's two looks after the revoke, "
                           f"{float(column.checkpoint_time('revoked-b')) - float(column.checkpoint_time('revoked-a')):.3f} s "
                           "apart, are byte-for-byte the same on every page: nothing was written between them."]),
        text_step(column, column.time("FW retirement generation=1 "),
                  [f"The driver's next write faults (signal {signal}, SIGSEGV) and it exits.",
                   f"The supervisor retires it: it removes all {retired['revoked']} pages from the "
                   f"device's IOMMU domain and sees all {retired['probes']} probe reads refused."],
                  [f"signal={signal}", f"revoked={retired['revoked']}",
                   f"probes_refused={retired['probes']}"],
                  f"{column.scenario}/serial-text.log"),
        checkpoint(column, "verify-g2",
                   ["Driver 2 gets the same pages, marks them through its own mapping and finds "
                    "them intact."], engine=False),
    ]
    column.crash = crash
    return {
        "key": "leased", "tab": "Leased pages", "run": LEASED_RUN, "columns": [column], "steps": [steps],
        "title": "Leased pages: a driver that stops answering",
        "lead": "With --leased-pages (off by default) a driver maps its DMA pages and writes them "
                "directly, with no copies through the supervisor. Here the danger is the driver's "
                "own CPU writes, not the device: the DMA engine is idle throughout. The supervisor "
                "must take the mapping back from a driver that is still running.",
        "titles": ("Driver 1 writes its pages directly",
                   "The driver goes silent and keeps writing",
                   "The deadline",
                   "After the revoke",
                   "The driver faults and is retired",
                   "Driver 2"),
        "summary": summary_leased,
        "totals_extra": f"; {LEASED_CRASH}/verdict.json",
        "summary_title": "Both leased-pages scenarios",
    }


def summary_leased(column):
    checks = column.verdict["checks"]
    m = column.crash.verdict["measurements"]
    crash_checks = column.crash.verdict["checks"]
    return ([f"this scenario's judge: {sum(c['passed'] for c in checks)} of {len(checks)} checks "
             "passed",
             f"the crash-with-DMA-in-flight plan in leased mode ({LEASED_CRASH}): transfer pending at "
             f"{m['outstanding_at_death']} of {m['recovery_trials']} crashes, reused buffers "
             f"overwritten {m['corrupted_reuse']}, judge {sum(c['passed'] for c in crash_checks)} of "
             f"{len(crash_checks)} checks passed"],
            "Passing means the judge found the pages unchanged after the revoke and the next "
            "driver's pages intact.")


PROBE_WHO = (("control", "root, no type", "the control"),
             ("policy-alone", "root, as fw_driver_t", "the type alone"),
             ("identity-alone", "uid 48001, no type", "the user alone"),
             ("deployed", "uid 48001, as fw_driver_t", "how the driver runs"))
PROBE_OPS = (("pci-config-read", "read PCI config"), ("pci-attach-owner", "claim the PCI device"),
             ("map-device-registers", "map registers"), ("io-privilege", "I/O privilege"),
             ("interrupt-attach", "attach interrupt"), ("iommu-object", "create IOMMU object"))


class ProbeColumn(Timed):
    def __init__(self, run_root):
        self.scenario, self.title, self.subtitle = PROBE, "Under the policy", ""
        self.dir = Path(run_root) / PROBE
        self.times = timeline(self.dir)
        self.lines = secpol_oracle.lines_of(self.dir)
        self.verdict = json.loads((self.dir / "verdict.json").read_text())
        self.results = secpol_oracle.probe_results(self.lines)
        if self.results != self.verdict["measurements"]["results"]:
            raise ValueError("policy: the probe parse disagrees with the recorded verdict")
        if [op for op, _ in PROBE_OPS] != list(secpol_oracle.OPERATIONS) or \
                [who for who, *_ in PROBE_WHO] != list(secpol_oracle.IDENTITIES):
            raise ValueError("policy: the page's operations or identities differ from the judge's")
        self.summary = json.loads((Path(run_root) / "summary.json").read_text())
        self.records = {}
        for line in (self.dir / "checkpoints.jsonl").read_text("ascii").splitlines():
            record = json.loads(line)
            self.records[record["name"]] = record

    def value(self, pattern):
        for line in self.lines:
            match = re.fullmatch(pattern, line)
            if match:
                return match.group(1)
        raise ValueError(f"policy: no console line matching {pattern!r}")


def probe_cell(result):
    if result == "allowed":
        return "allowed", "allowed"
    if result.startswith("refused:"):
        kind, code = result.split(":", 1)[1].split("=")
        return "refused", f"refused ({'errno' if kind == 'errno' else 'PCI error'} {code})"
    return "faulted", f"did not finish (exit {result.rsplit('=', 1)[1]})"


def render_probe_table(results):
    head = "".join(f"<th scope=\"col\">{escape(label)}</th>" for _, label in PROBE_OPS)
    rows = []
    for who, identity, meaning in PROBE_WHO:
        cells = []
        for op, _ in PROBE_OPS:
            kind, text = probe_cell(results[who][op])
            if who == "control":
                kind = "control"
            cells.append(f'<td class="{kind}">{escape(text)}</td>')
        rows.append(f'<tr><th scope="row">{escape(identity)}<span>{escape(meaning)}</span></th>'
                    f'{"".join(cells)}</tr>')
    return (f'<div class="table"><table><thead><tr><th scope="col">Process</th>{head}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


def scene_policy(root):
    column = ProbeColumn(root)
    typed = secpol_oracle.lines_of(Path(root) / "crash-outstanding")
    supervisor = secpol_oracle.find(typed, r"FW secpol self=(\S+) self_id=\d+ driver_type=(\S+) .*")
    spawned = secpol_oracle.find(typed, r"FW spawn generation=(\d+) pid=\d+")
    driver_types = secpol_oracle.find(typed, r"FW driver_type generation=(\d+) type_id=(\d+)")
    if (supervisor != [(secpol_oracle.SUPERVISOR_TYPE, secpol_oracle.DRIVER_TYPE)] or not spawned
            or [g for g, _ in driver_types] != [g for g, in spawned]):
        raise ValueError("policy: the supervisor's type or a driver generation's type is missing")
    pushed = column.value(r"FW_TEST secpol_push=(\d+)")
    again = column.value(r"FW_TEST secpol_second_push=(\d+)")
    before, after = column.records["probe-before"], column.records["probe-after"]
    same = before["pci"]["command"] == after["pci"]["command"] and before["context"] == after["context"]
    if pushed != "0" or again == "0" or not same:
        raise ValueError("policy: the push, the refused second push or the unchanged device is missing")
    probe_steps = [
        text_step(column, column.time("FW_TEST secpol_push="),
                  ["The boot image pushes the hand-written policy before FIREWALL X starts. A "
                   "second push of the same policy is refused.",
                   f"In the crash-with-DMA-in-flight scenario under the policy, the supervisor "
                   f"runs as {supervisor[0][0]} and all {len(spawned)} driver generations reach it "
                   f"as {supervisor[0][1]}."],
                  [f"secpol_push={pushed}", f"secpol_second_push={again}"],
                  f"{PROBE}/serial-text.log; crash-outstanding/serial-text.log"),
        {"time": column.time("FW_TEST probe who=control "),
         "says": ["Six direct device operations, each tried in its own process under four "
                  "identities. The deployed driver identity is refused all six; so is uid 48001 "
                  "without the type, so for device access the non-root user does the work.",
                  "The type alone, given to a root process, refused register mapping, I/O "
                  "privilege and interrupt attach. In this setup it did not stop the exclusive PCI claim or the "
                  "IOMMU object, and the first config read faulted."],
         "facts": [], "buffers": render_probe_table(column.results), "cells": [],
         "source": f"{PROBE}/serial-text.log (FW_PROBE and FW_TEST probe lines)"},
        {"time": column.checkpoint_time("probe-after"),
         "says": ["The host reads the device before and after the probe: the command register and "
                  "the VT-d context are unchanged."],
         "facts": [f"command 0x{before['pci']['command']:04x} → 0x{after['pci']['command']:04x}",
                   context_text(after["context"])],
         "buffers": "", "cells": [],
         "source": f"{PROBE}/checkpoints.jsonl, checkpoints probe-before and probe-after"},
    ]
    return {
        "key": "policy", "tab": "Security policy", "run": SECPOL_RUN, "columns": [column], "steps": [probe_steps],
        "title": "Under a QNX security policy",
        "lead": "Not a crash: the whole matrix was run again in an image that pushes a QNX security "
                "policy, and a probe tried the device directly under four identities. pci-server, "
                "SMMUMAN and the guardian run with no type; the policy covers the FIREWALL X "
                "processes, not the whole system.",
        "titles": ("The policy is in force", "Direct device access", "The device after the probe"),
        "summary": summary_policy, "totals_extra": f"; {SECPOL_RUN}/summary.json",
        "summary_title": "The probe and the matrix under the policy",
    }


def summary_policy(column):
    matrix = column.summary["matrix"]
    checks = column.verdict["checks"]
    failed = [c["name"] for c in checks if not c["passed"]]
    outsider = sorted({name for names in matrix["failed_checks"].values() for name in names})
    if any("outsider" not in name for name in outsider):
        raise ValueError("policy: a matrix scenario failed a check other than an outsider check")
    return ([f"probe judge: {sum(c['passed'] for c in checks)} of {len(checks)} checks passed; "
             f"failed: {', '.join(failed) or 'none'}",
             f"matrix under the policy: {matrix['passed']} of {matrix['scenarios']} scenarios passed "
             "every check",
             f"the other {len(matrix['failed'])} failed only checks that the supervisor itself "
             "refuses an outside process; under the policy the kernel refuses a non-root outsider "
             "first"],
            "The failed probe check is the type-alone row above, reported as recorded.")


def column_role(column):
    """A visual accent only: FIREWALL X and its guardian, the unsafe baseline, or neither."""
    if column.title.startswith(("FIREWALL X", "With fw-qnx-guardian", "Under the policy")):
        return "protected"
    if column.title.startswith(("Unsafe", "The driver alone")):
        return "unsafe"
    return "baseline"


def render_fact(text):
    for separator in (": ", "="):
        if separator in text and not text.startswith(("command ", "VT-d")):
            key, value = text.split(separator, 1)
            return (f'<li><span class="k">{escape(key)}</span>'
                    f'<span class="v">{escape(value)}</span></li>')
    return f'<li><span class="v">{escape(text)}</span></li>'


def render_column(column, step):
    says = "".join(f"<li>{escape(text)}</li>" for text in step["says"])
    facts = "".join(render_fact(text) for text in step["facts"])
    facts = f'<ul class="facts">{facts}</ul>' if facts else ""
    subtitle = f' <span class="sub">{escape(column.subtitle)}</span>' if column.subtitle else ""
    return f"""
      <section class="column role-{column_role(column)}" aria-label="{escape(column.title)}">
        <header class="column-head">
          <h4>{escape(column.title)}{subtitle}</h4>
          <p class="time" title="host time since the emulator started"><span>t = {escape(step['time'])} s</span> since the emulator started</p>
        </header>
        <ul class="says">{says}</ul>
        {facts}
        <div class="evidence">{step['buffers']}</div>
        <p class="source"><span>Source</span> {escape(step['source'])}</p>
      </section>"""


def render_scene(scene, number):
    key, columns = scene["key"], scene["columns"]
    if len(scene["titles"]) != len(scene["steps"][0]):
        raise ValueError(f"{key}: step titles and steps disagree")
    titles = list(scene["titles"]) + [scene["summary_title"]]
    sections = []
    for index, title in enumerate(scene["titles"]):
        pair = "".join(render_column(column, scene["steps"][n][index])
                       for n, column in enumerate(columns))
        sections.append(f"""
      <section class="step" id="{key}-step-{index + 1}" aria-labelledby="{key}-{index + 1}-title">
        <h3 id="{key}-{index + 1}-title"><span class="n">{index + 1}</span> {escape(title)}</h3>
        <div class="pair cols-{len(columns)}">{pair}</div>
      </section>""")
    totals = []
    for column in columns:
        facts, meaning = scene["summary"](column)
        items = "".join(f"<li>{escape(fact)}</li>" for fact in facts)
        totals.append(f"""
      <section class="column role-{column_role(column)}" aria-label="{escape(column.title)} totals">
        <header class="column-head"><h4>{escape(column.title)}</h4></header>
        <ul class="totals">{items}</ul>
        <p class="meaning">{escape(meaning)}</p>
        <p class="source"><span>Source</span> {escape(column.scenario)}/verdict.json{scene.get("totals_extra", "")}</p>
      </section>""")
    last = len(scene["titles"]) + 1
    sections.append(f"""
      <section class="step summary" id="{key}-step-{last}" aria-labelledby="{key}-{last}-title">
        <h3 id="{key}-{last}-title"><span class="n">{last}</span> {escape(scene['summary_title'])}</h3>
        <div class="pair cols-{len(columns)}">{"".join(totals)}</div>
      </section>""")
    rail = "".join(f'<li><button type="button" aria-label="Step {i + 1}: {escape(title)}">'
                   f'<span class="n">{i + 1}</span><span class="t">{escape(title)}</span></button></li>'
                   for i, title in enumerate(titles))
    return f"""
  <section class="scene" id="{key}" data-scene="{key}" aria-labelledby="{key}-title">
    <header class="scene-head">
      <p class="eyebrow">View {number} of 6</p>
      <h2 id="{key}-title">{escape(scene['title'])}</h2>
      <p class="lead">{escape(scene['lead'])}</p>
      <p class="labels"><span class="label">[NATIVE-HW-EMULATED]</span> <span class="label">run {escape(scene['run'])}</span></p>
    </header>
    <nav class="controls" aria-label="{escape(scene['title'])} steps" hidden>
      <div class="bar">
        <button type="button" class="back" aria-label="Previous step">&larr;</button>
        <span class="status" role="status" aria-live="polite"></span>
        <button type="button" class="next">Next &rarr;</button>
      </div>
      <div class="progress" aria-hidden="true"><span></span></div>
      <ol class="dots">{rail}</ol>
    </nav>
    <div class="steps">{"".join(sections)}
    </div>
  </section>"""


STYLE = """
:root { color-scheme: light dark;
  --ink: #17181c; --muted: #5d606b; --faint: #676a75; --line: #e3e4ea; --line-strong: #cfd1d9;
  --page: #f6f7f9; --surface: #ffffff; --panel: #fbfbfd;
  --accent: #2f5fb3; --accent-soft: #e8eefa; --accent-ink: #ffffff;
  --bad: #b3261e; --bad-bg: #fdecea; --unsafe: #9a6b1f;
  --shadow: 0 1px 2px rgba(20, 22, 30, .06), 0 4px 16px rgba(20, 22, 30, .05);
  --radius: 14px; --mono: ui-monospace, "SF Mono", "Cascadia Mono", "JetBrains Mono", Menlo, monospace;
  font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", sans-serif; }
@media (prefers-color-scheme: dark) { :root {
  --ink: #ecedf2; --muted: #a9acb8; --faint: #9295a3; --line: #2c2e36; --line-strong: #3b3e48;
  --page: #0f1014; --surface: #17181e; --panel: #1c1d24;
  --accent: #8fb3ff; --accent-soft: #1c2a47; --accent-ink: #0f1014;
  --bad: #ff8a80; --bad-bg: #3a1714; --unsafe: #e0b46a;
  --shadow: 0 1px 2px rgba(0, 0, 0, .4), 0 6px 20px rgba(0, 0, 0, .25); } }
* { box-sizing: border-box; }
html { scroll-padding-top: 4.4rem; }
body { margin: 0; background: var(--page); color: var(--ink); -webkit-font-smoothing: antialiased; }
.wrap { max-width: 92rem; margin: 0 auto; padding: 0 clamp(1rem, 3vw, 2.5rem); }
code { font-family: var(--mono); font-size: .86em; }
button { font: inherit; color: inherit; cursor: pointer; }
button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

/* Header */
.hero { padding: 1.25rem 0 .75rem; }
.hero-top { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: .5rem 1rem; margin-bottom: .5rem; }
.repo { font-size: .85rem; font-weight: 600; color: var(--accent); text-decoration: none; border: 1px solid var(--line-strong); border-radius: 999px; padding: .2rem .8rem; background: var(--surface); }
.repo:hover { border-color: var(--accent); }
.repo:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.kicker { margin: 0; font: 600 .78rem/1 var(--mono); letter-spacing: .08em; text-transform: uppercase; color: var(--accent); }
h1 { font-size: clamp(1.6rem, 3vw, 2.2rem); line-height: 1.15; letter-spacing: -.02em; margin: 0 0 .4rem; }
.hero .lead { font-size: 1rem; color: var(--muted); max-width: 74rem; margin: 0; }
.legend { list-style: none; display: flex; flex-wrap: wrap; gap: .5rem 1.25rem; padding: 0; margin: .75rem 0 0; font-size: .85rem; color: var(--muted); }
.legend li { display: flex; align-items: center; gap: .45rem; }
.swatch { width: 1.1rem; height: .8rem; border-radius: 3px; border: 1px solid var(--line-strong); background: var(--surface); display: inline-block; }
.swatch.outlined { border: 2px solid var(--accent); }
.swatch.defect { border: 2px solid var(--bad); background: var(--bad-bg); }

/* View picker */
nav.scenes { position: sticky; top: 0; z-index: 20; background: color-mix(in srgb, var(--page) 88%, transparent);
  backdrop-filter: saturate(1.4) blur(10px); -webkit-backdrop-filter: saturate(1.4) blur(10px);
  border-bottom: 1px solid var(--line); }
nav.scenes .wrap { display: flex; gap: .4rem; overflow-x: auto; padding-top: .6rem; padding-bottom: .6rem; scrollbar-width: thin; }
nav.scenes button { flex: 0 0 auto; display: flex; align-items: center; gap: .5rem; border: 1px solid var(--line);
  background: var(--surface); border-radius: 999px; padding: .4rem .9rem .4rem .45rem; font-size: .9rem; color: var(--muted);
  transition: background .15s, color .15s, border-color .15s; }
nav.scenes button:hover { color: var(--ink); border-color: var(--line-strong); }
nav.scenes button .n { display: grid; place-items: center; width: 1.5rem; height: 1.5rem; border-radius: 50%;
  background: var(--panel); border: 1px solid var(--line); font: 600 .76rem/1 var(--mono); }
nav.scenes button[aria-current="true"] { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }
nav.scenes button[aria-current="true"] .n { background: transparent; border-color: currentColor; }

/* A view */
.scene { padding: 1.1rem 0 1rem; }
.scene-head { display: grid; grid-template-columns: 1fr auto; align-items: center; gap: .4rem 1rem; }
.scene-head .eyebrow { grid-column: 1; grid-row: 1; }
.scene-head .labels { grid-column: 2; grid-row: 1; justify-content: flex-end; }
.scene-head h2, .scene-head .lead { grid-column: 1 / -1; }
@media (max-width: 40rem) { .scene-head .labels { grid-column: 1 / -1; grid-row: auto; justify-content: flex-start; } }
html:not(.js) .scene + .scene { border-top: 1px solid var(--line); }
.eyebrow { margin: 0; font: 600 .76rem/1 var(--mono); letter-spacing: .08em; text-transform: uppercase; color: var(--faint); }
h2 { font-size: clamp(1.35rem, 2.6vw, 1.8rem); letter-spacing: -.01em; line-height: 1.2; margin: 0; }
.scene-head .lead { color: var(--muted); max-width: 74rem; margin: 0; }
.labels { margin: 0; display: flex; flex-wrap: wrap; gap: .4rem; }
.label { font: 600 .75rem/1.7 var(--mono); border: 1px solid var(--line-strong); border-radius: 6px; padding: 0 .45rem; color: var(--muted); background: var(--surface); }

/* Step controls */
nav.controls { position: sticky; top: 3.6rem; z-index: 10; margin: .9rem 0 .25rem; background: var(--surface);
  border: 1px solid var(--line); border-radius: var(--radius); box-shadow: var(--shadow); padding: .7rem .8rem .55rem; }
.bar { display: flex; align-items: center; gap: .75rem; }
.bar .status { flex: 1; font-size: .9rem; color: var(--muted); font-variant-numeric: tabular-nums; }
.bar .status b { color: var(--ink); font-weight: 600; }
.bar button { border: 1px solid var(--line); background: var(--panel); border-radius: 10px; padding: .45rem .9rem; transition: background .15s, border-color .15s, opacity .15s; }
.bar button:hover:not([disabled]) { border-color: var(--line-strong); }
.bar .next { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); font-weight: 600; }
.bar button[disabled] { opacity: .35; cursor: default; }
.progress { height: 3px; background: var(--line); border-radius: 3px; margin: .6rem 0 .5rem; overflow: hidden; }
.progress span { display: block; height: 100%; width: 0; background: var(--accent); border-radius: 3px; transition: width .3s ease; }
ol.dots { list-style: none; margin: 0; padding: 0 0 .15rem; display: flex; gap: .3rem; overflow-x: auto; scrollbar-width: none; }
ol.dots::-webkit-scrollbar { display: none; }
ol.dots button { display: flex; align-items: center; gap: .4rem; border: 0; background: none; border-radius: 8px;
  padding: .3rem .55rem .3rem .3rem; font-size: .8rem; color: var(--faint); white-space: nowrap; max-width: 17rem; transition: background .15s, color .15s; }
ol.dots button:hover { background: var(--panel); color: var(--ink); }
ol.dots .n { flex: 0 0 auto; display: grid; place-items: center; width: 1.35rem; height: 1.35rem; border-radius: 50%;
  border: 1px solid var(--line-strong); font: 600 .76rem/1 var(--mono); }
ol.dots .t { overflow: hidden; text-overflow: ellipsis; }
ol.dots button.done { color: var(--muted); }
ol.dots button.done .n { background: var(--accent-soft); border-color: transparent; color: var(--accent); }
ol.dots button[aria-current="step"] { background: var(--accent-soft); color: var(--ink); }
ol.dots button[aria-current="step"] .n { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }

@media (min-width: 70rem) {
  nav.controls:not([hidden]) { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; align-items: center; gap: .6rem; padding: .5rem .6rem; }
  .bar { display: contents; }
  .bar .back { grid-column: 1; grid-row: 1; }
  .bar .next { grid-column: 3; grid-row: 1; min-width: 6.5rem; }
  .bar .status { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  .progress { display: none; }
  ol.dots { grid-column: 2; grid-row: 1; display: grid; grid-auto-flow: column; grid-auto-columns: minmax(0, 1fr); overflow: visible; padding: 0; }
  ol.dots li { display: flex; min-width: 0; }
  ol.dots button { width: 100%; max-width: none; white-space: normal; text-align: left; line-height: 1.25; }
  ol.dots .t { overflow: visible; }
}

/* Steps and columns */
.step { padding: 1rem 0 .5rem; }
.js .step[hidden], .js .scene[hidden] { display: none; }
.js .step.enter { animation: enter .28s ease both; }
.js .step.enter.from-left { animation-name: enter-left; }
@keyframes enter { from { opacity: 0; transform: translateX(14px); } to { opacity: 1; transform: none; } }
@keyframes enter-left { from { opacity: 0; transform: translateX(-14px); } to { opacity: 1; transform: none; } }
h3 { display: flex; align-items: center; gap: .6rem; font-size: 1.15rem; margin: 0 0 .9rem; }
h3 .n { display: grid; place-items: center; width: 1.8rem; height: 1.8rem; border-radius: 50%; background: var(--ink); color: var(--page); font: 600 .8rem/1 var(--mono); flex: 0 0 auto; }
.pair { display: grid; gap: 1rem; grid-template-columns: 1fr; }
@media (min-width: 60rem) { .pair.cols-2 { grid-template-columns: 1fr 1fr; } .pair.cols-3 { grid-template-columns: 1fr 1fr; } }
@media (min-width: 84rem) { .pair.cols-3 { grid-template-columns: 1fr 1fr 1fr; } }
.column { position: relative; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius);
  box-shadow: var(--shadow); padding: 1.05rem 1.1rem 1rem; min-width: 0; overflow: hidden; }
.column.role-protected { border-color: color-mix(in srgb, var(--accent) 40%, var(--line)); }
.column::before { content: ""; position: absolute; inset: 0 0 auto 0; height: 3px; background: var(--line-strong); }
.column.role-protected::before { background: var(--accent); }
.column.role-unsafe::before { background: var(--unsafe); }
.column-head { margin-bottom: .55rem; }
h4 { font-size: 1.02rem; margin: 0; }
h4 .sub { font-weight: 500; font-size: .8rem; color: var(--muted); background: var(--panel); border: 1px solid var(--line); border-radius: 999px; padding: .05rem .5rem; margin-left: .3rem; white-space: nowrap; }
.time { margin: .25rem 0 0; font-size: .76rem; color: var(--faint); }
.time span { font-family: var(--mono); color: var(--muted); }
ul.says { margin: 0 0 .75rem; padding-left: 1.1rem; }
ul.says li { margin: .2rem 0; }
ul.says li::marker { color: var(--faint); }
ul.facts { list-style: none; padding: 0; margin: 0 0 .8rem; display: flex; flex-wrap: wrap; gap: .35rem; }
ul.facts li { display: inline-flex; font: .76rem/1.75 var(--mono); border: 1px solid var(--line); border-radius: 6px; overflow: hidden; background: var(--panel); }
ul.facts .k { padding: 0 .45rem; color: var(--muted); border-right: 1px solid var(--line); }
ul.facts .v { padding: 0 .45rem; font-weight: 600; }
ul.totals { margin: .2rem 0 .7rem; padding: 0; list-style: none; }
ul.totals li { padding: .45rem 0; border-bottom: 1px dashed var(--line); font-variant-numeric: tabular-nums; }
ul.totals li:last-child { border-bottom: 0; }
p.meaning { color: var(--muted); font-size: .9rem; margin: 0; }

@media (min-width: 60rem) {
  .pair.cols-2 > .column, .pair.cols-3 > .column { display: grid; grid-template-rows: subgrid; grid-row: span 5; row-gap: 0; align-content: start; }
  .column > .column-head { grid-row: 1; }
  .column > .says, .column > .totals { grid-row: 2; }
  .column > .facts { grid-row: 3; }
  .column > .meaning { grid-row: 3 / 5; }
  .column > .evidence { grid-row: 4; min-width: 0; }
  .column > .source { grid-row: 5; }
}

/* Memory pages */
.buffers { display: grid; grid-template-columns: repeat(auto-fit, minmax(7.25rem, 1fr)); gap: .5rem; }
.pair.cols-1 .buffers { max-width: 52rem; }
.buffer { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: .6rem .65rem .5rem; min-width: 0; transition: border-color .15s; }
.buffer.victim { border: 2px solid var(--accent); }
.buffer.stale { background: var(--bad-bg); border: 2px solid var(--bad); }
.buffer p { margin: 0; }
.buffer .name { font: .75rem/1.4 var(--mono); color: var(--faint); }
.buffer .content { font-weight: 650; font-size: .95rem; line-height: 1.3; margin: .15rem 0 .3rem !important; overflow-wrap: anywhere; }
.buffer .flag { color: var(--bad); font-weight: 700; font-size: .76rem; margin-bottom: .25rem !important; }
.buffer .flag::before { content: "\\26A0\\FE0E  "; }
.buffer .access { font-size: .76rem; color: var(--muted); }
.strip { display: grid; grid-template-columns: repeat(16, 1fr); gap: 1px; height: .55rem; margin: .4rem 0 .3rem; border-radius: 3px; overflow: hidden; }
.strip i { background: var(--accent); }
.buffer.stale .strip i { background: var(--bad); }
.buffer details { font-size: .76rem; margin-top: .2rem; }
.buffer summary { cursor: pointer; color: var(--muted); }
.buffer code { display: block; font-size: .75rem; word-break: break-all; margin-top: .25rem; }
p.note { font-size: .86rem; color: var(--muted); margin: .6rem 0 0; }
.source { font: .75rem/1.5 var(--mono); color: var(--faint); word-break: break-word; margin: .75rem 0 0; }
.source span { font-family: system-ui, sans-serif; font-weight: 600; text-transform: uppercase; letter-spacing: .06em; font-size: .75rem; margin-right: .35rem; }

/* The probe table */
.table { overflow-x: auto; border: 1px solid var(--line); border-radius: 10px; }
table { border-collapse: collapse; font-size: .85rem; width: 100%; background: var(--surface); }
th, td { border-bottom: 1px solid var(--line); padding: .55rem .65rem; text-align: left; vertical-align: top; }
tr:last-child th, tr:last-child td { border-bottom: 0; }
thead th { font-weight: 600; font-size: .78rem; color: var(--muted); background: var(--panel); }
tbody th { font-weight: 600; white-space: nowrap; }
tbody th span { display: block; font-weight: 400; color: var(--muted); font-size: .78rem; }
td.refused { color: var(--muted); }
td.allowed { background: var(--bad-bg); color: var(--bad); font-weight: 700; }
td.control { color: var(--ink); }
td.faulted { color: var(--muted); font-style: italic; }

footer { margin: 2.5rem 0 0; border-top: 1px solid var(--line); padding: 1.5rem 0 3rem; color: var(--muted); font-size: .88rem; }
footer p { max-width: 70rem; margin: 0; }
.keys { margin-top: .6rem !important; color: var(--faint); }
kbd { font: .76rem var(--mono); border: 1px solid var(--line-strong); border-bottom-width: 2px; border-radius: 4px; padding: 0 .3rem; background: var(--surface); }
@media (max-width: 69.99rem) { ol.dots .t { display: none; } ol.dots button { padding: .3rem; } }
@media (max-width: 40rem) { nav.controls { top: 3.4rem; } .bar .next { padding: .45rem .7rem; } }
@media (prefers-reduced-motion: reduce) { .js .step.enter { animation: none; } .progress span, button, nav.scenes button, .bar button, ol.dots button, .buffer { transition: none; } }
@media (forced-colors: active) { .buffer.stale { border: 3px double CanvasText; } .strip { display: none; } }
@media print { nav.scenes, nav.controls { display: none; } .step[hidden], .scene[hidden] { display: block !important; } .column { box-shadow: none; } }
"""

SCRIPT = """
document.documentElement.classList.add('js');
const scenes = [...document.querySelectorAll('.scene')];
const tabs = [...document.querySelectorAll('nav.scenes button')];
const state = new Map();
const calm = window.matchMedia('(prefers-reduced-motion: reduce)');
function address(scene) { history.replaceState(null, '', `#${scene.dataset.scene}-${state.get(scene) + 1}`); }
function showStep(scene, index, how) {
  const steps = [...scene.querySelectorAll('.step')];
  const before = state.has(scene) ? state.get(scene) : 0;
  const current = Math.max(0, Math.min(steps.length - 1, index));
  state.set(scene, current);
  steps.forEach((step, i) => {
    step.hidden = i !== current;
    step.classList.remove('enter', 'from-left');
    if (i === current && how) { void step.offsetWidth; step.classList.add('enter'); if (current < before) step.classList.add('from-left'); }
  });
  const dots = [...scene.querySelectorAll('.dots button')];
  dots.forEach((dot, i) => {
    if (i === current) dot.setAttribute('aria-current', 'step'); else dot.removeAttribute('aria-current');
    dot.classList.toggle('done', i < current);
  });
  if (dots[current] && how) dots[current].scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: calm.matches ? 'auto' : 'smooth' });
  scene.querySelector('.back').disabled = current === 0;
  scene.querySelector('.next').disabled = current === steps.length - 1;
  scene.querySelector('.next').innerHTML = current === steps.length - 2 ? 'Totals &rarr;' : 'Next &rarr;';
  const title = steps[current].querySelector('h3').textContent.replace(/^\\s*\\d+\\s*/, '');
  scene.querySelector('.status').innerHTML = `<b>Step ${current + 1}</b> of ${steps.length} &middot; ${title}`;
  scene.querySelector('.progress span').style.width = `${((current + 1) / steps.length) * 100}%`;
  if (how) {
    address(scene);
    const nav = scene.querySelector('nav.controls');
    if (nav.getBoundingClientRect().top < 0 || steps[current].getBoundingClientRect().top < 0)
      nav.scrollIntoView({ block: 'start', behavior: calm.matches ? 'auto' : 'smooth' });
  }
}
function showScene(key, how) {
  scenes.forEach((scene) => { scene.hidden = scene.dataset.scene !== key; });
  tabs.forEach((tab) => tab.setAttribute('aria-current', String(tab.dataset.scene === key)));
  const tab = tabs.find((t) => t.dataset.scene === key);
  if (tab) tab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  if (how) address(scenes.find((s) => s.dataset.scene === key));
}
scenes.forEach((scene) => {
  scene.querySelector('nav.controls').hidden = false;
  scene.querySelector('.back').addEventListener('click', () => showStep(scene, state.get(scene) - 1, 'click'));
  scene.querySelector('.next').addEventListener('click', () => showStep(scene, state.get(scene) + 1, 'click'));
  scene.querySelectorAll('.dots button').forEach((dot, i) => dot.addEventListener('click', () => showStep(scene, i, 'click')));
  let x = null;
  scene.addEventListener('touchstart', (e) => { x = e.touches.length === 1 ? e.touches[0].clientX : null; }, { passive: true });
  scene.addEventListener('touchend', (e) => {
    if (x === null || e.target.closest('.table, ol.dots')) return;
    const dx = e.changedTouches[0].clientX - x;
    if (Math.abs(dx) > 60) showStep(scene, state.get(scene) + (dx < 0 ? 1 : -1), 'swipe');
    x = null;
  });
  showStep(scene, 0);
});
tabs.forEach((tab) => tab.addEventListener('click', () => {
  showScene(tab.dataset.scene, 'click');
  window.scrollTo({ top: 0, behavior: calm.matches ? 'auto' : 'smooth' });
}));
document.querySelector('nav.scenes').hidden = false;
document.addEventListener('keydown', (event) => {
  if (event.target.closest('details, input, textarea') || event.altKey || event.ctrlKey || event.metaKey) return;
  const scene = scenes.find((s) => !s.hidden);
  const last = scene.querySelectorAll('.step').length - 1;
  const moves = { ArrowRight: state.get(scene) + 1, ArrowLeft: state.get(scene) - 1, Home: 0, End: last };
  if (event.key in moves) { event.preventDefault(); showStep(scene, moves[event.key], 'key'); }
});
// Open on a view and step named in the address: #nic-4, #silent-2, #crash-6 (#step-6 means crash).
function openFromAddress() {
  const named = /^#(?:(crash|silent|nic|dropin|leased|policy)-|step-)(\\d+)$/.exec(location.hash);
  const key = named && named[1] ? named[1] : 'crash';
  showScene(key);
  if (named) showStep(scenes.find((s) => s.dataset.scene === key), Number(named[2]) - 1);
}
window.addEventListener('hashchange', openFromAddress);
openFromAddress();
"""


def render(run_root, nic_root, dropin_root, leased_root, secpol_root):
    # The run names are printed on the page; a rerun must update them here, not only in the Makefile.
    for root, name in ((run_root, RUN), (nic_root, NIC_RUN), (dropin_root, DROPIN_RUN),
                       (leased_root, LEASED_RUN), (secpol_root, SECPOL_RUN)):
        if Path(root).resolve().name != name:
            raise ValueError(f"{root} is not the run {name} this page names; update the constants")
    scenes = [scene_crash(run_root), scene_silent(run_root), scene_nic(nic_root),
              scene_dropin(dropin_root), scene_leased(leased_root), scene_policy(secpol_root)]
    tabs = "".join(f'<button type="button" data-scene="{s["key"]}" title="{escape(s["title"])}">'
                   f'<span class="n">{n}</span>'
                   f'{escape(s["tab"])}</button>' for n, s in enumerate(scenes, start=1))
    body = "".join(render_scene(scene, n) for n, scene in enumerate(scenes, start=1))
    names = (RUN, NIC_RUN, DROPIN_RUN, LEASED_RUN, SECPOL_RUN)
    archives = ", ".join(f"<code>evidence/native/{escape(name)}.tar.xz</code>" for name in names[:-1])
    archives += f" and <code>evidence/native/{escape(names[-1])}.tar.xz</code>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>FIREWALL X: recorded runs, replayed</title>
<style>{STYLE}</style>
</head>
<body>
<header class="hero"><div class="wrap">
  <div class="hero-top">
    <p class="kicker">FIREWALL X &middot; evidence replay</p>
    <a class="repo" href="https://github.com/Kevincruz2005/firewall-x">Source and evidence on GitHub &rarr;</a>
  </div>
  <h1>Recorded runs, replayed step by step</h1>
  <p class="lead">QNX 8.0 in QEMU with emulated Intel VT-d, judged from the host. Side-by-side
    columns are separate runs of the same plan. Every buffer below is the memory the host read from
    the paused machine; every sentence is read from that run's logs.</p>
  <ul class="legend">
    <li><span class="swatch outlined"></span> the buffer each step is about (buffer 2, or the transfer's destination)</li>
    <li><span class="swatch defect"></span> a defect, decided from the bytes or the device's mapping</li>
    <li><span class="label">t = 0.5 s</span> host time since the emulator started</li>
  </ul>
</div></header>
<nav class="scenes" aria-label="Views" hidden><div class="wrap">{tabs}</div></nav>
<main class="wrap">{body}
</main>
<footer><div class="wrap">
  <p>Built by <code>make replay</code> from {archives}.
    <code>make verify-published</code> rejudges the full run and checks that this page matches the
    archives. Buffer 2, or the transfer's destination page, is outlined. "STALE", "OVERWRITTEN" and
    "WRITTEN" are decided from the bytes alone; "STILL REACHABLE" from the device's IOMMU mapping and
    command register, both read by the host. Only the first {SHOWN_BYTES} bytes of each 4 KiB page are
    shown, as text under "bytes" and as the strip above it (darker is a larger byte value); the
    SHA-256 covers the whole page.</p>
  <p class="keys">Keys: <kbd>&larr;</kbd> <kbd>&rarr;</kbd> step, <kbd>Home</kbd> <kbd>End</kbd> first and last step. On a touch screen, swipe.</p>
</div></footer>
<script>{SCRIPT}</script>
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_root", type=Path, help=f"the unpacked {RUN} directory")
    parser.add_argument("nic_root", type=Path, help=f"the unpacked {NIC_RUN} directory")
    parser.add_argument("dropin_root", type=Path, help=f"the unpacked {DROPIN_RUN} directory")
    parser.add_argument("leased_root", type=Path, help=f"the unpacked {LEASED_RUN} directory")
    parser.add_argument("secpol_root", type=Path, help=f"the unpacked {SECPOL_RUN} directory")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--check", action="store_true",
                        help="compare with the existing output instead of writing it")
    args = parser.parse_args(argv)
    page = render(args.run_root, args.nic_root, args.dropin_root, args.leased_root, args.secpol_root)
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
