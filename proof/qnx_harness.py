"""Boot a QNX test image and inspect the paused machine at each guest checkpoint.

The guest prints ``FW_CHECKPOINT`` lines and blocks. This host process stops the
emulator, reads the VT-d context entry, the EDU engine state and the named
physical pages through QMP, resumes and answers. None of those observations pass
through QNX or the code under test.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from proof.qnx_wire import WireSender


PAGE_BYTES = 4096
MAX_CHECKPOINTS = 5000
MAX_LINE = 16384
VTD_BASE = 0xFED90000
EDU_COMMAND = 0x98
# q35 maps PCI Express configuration space here (ECAM); one 4 KiB window per function.
PCIE_ECAM = 0xB0000000
CHECKPOINT = re.compile(
    r"FW_CHECKPOINT seq=(\d{1,6}) name=([a-z0-9-]{1,48}) devfn=0x([0-9a-f]{2}) "
    r"bar=0x([0-9a-f]{1,16}) pages=(none|pool|0x[0-9a-f]{1,16}(?:,0x[0-9a-f]{1,16}){0,3})"
)
# Announced by the trusted supervisor; lets other participants checkpoint the pool.
# A device's message-signalled interrupt as QEMU's IOMMU receives it (traced only
# for the interrupt scenarios). "cpu -1" marks a write made by a device.
MSI_WRITE = re.compile(r"memory_region_ops_write cpu -1 mr 0x[0-9a-f]+ addr 0xfee[0-9a-f]{5} "
                       r"value 0x([0-9a-f]+) size 4 name 'vtd-ir'")
EDU_IRQ_STATUS = 0x24
CAPABILITY_MSI = 0x05
POOL = re.compile(r"FW pool devfn=0x([0-9a-f]{2}) bar=0x([0-9a-f]{1,16}) "
                  r"base=0x([0-9a-f]{1,16}) pages=([1-8])")


class Qmp:
    def __init__(self, path):
        deadline = time.monotonic() + 10
        while True:
            self.socket = socket.socket(socket.AF_UNIX)
            try:
                self.socket.connect(path)
                break
            except OSError:
                self.socket.close()
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        self.socket.settimeout(10)
        self.stream = self.socket.makefile("rwb")
        self._read()
        self.call("qmp_capabilities")

    def _read(self):
        line = self.stream.readline()
        if not line:
            raise OSError("QMP connection closed")
        return json.loads(line)

    def call(self, command, **arguments):
        message = {"execute": command}
        if arguments:
            message["arguments"] = arguments
        self.stream.write(json.dumps(message).encode() + b"\n")
        self.stream.flush()
        while True:
            reply = self._read()
            if "error" in reply:
                raise OSError(f"QMP {command} failed: {reply['error']}")
            if "return" in reply:
                return reply["return"]

    def words(self, address, count, width):
        letter = {4: "w", 8: "g"}[width]
        text = self.call("human-monitor-command",
                         **{"command-line": f"xp /{count}{letter}x {address:#x}"})
        values = []
        for line in text.splitlines():
            _, _, data = line.partition(":")
            values.extend(int(token, 16) for token in re.findall(r"0x[0-9a-f]+", data))
        if len(values) != count:
            raise OSError(f"unexpected physical memory reply: {text!r}")
        return values


def context_entry(qmp, devfn):
    """Walk the legacy-mode root and context tables for one bus 0 function."""
    status = qmp.words(VTD_BASE + 0x1C, 1, 4)[0]
    root_register = qmp.words(VTD_BASE + 0x20, 1, 8)[0]
    entry = {"translation_enabled": bool(status & 0x80000000), "present": False}
    if root_register & 0xC00:
        entry["unsupported_table_mode"] = True
        return entry
    root = root_register & ~0xFFF
    if not root:
        return entry
    root_low = qmp.words(root, 2, 8)[0]
    if not root_low & 1:
        return entry
    low, high = qmp.words((root_low & 0x000FFFFFFFFFF000) + devfn * 16, 2, 8)
    entry.update(
        present=bool(low & 1),
        translation_type=(low >> 2) & 3,
        second_level_table=low & 0x000FFFFFFFFFF000,
        address_width=high & 7,
        domain_id=(high >> 8) & 0xFFFF,
    )
    return entry


def pci_function(qmp, devfn):
    """Read one bus 0 function's identity and command register from the host side."""
    base = PCIE_ECAM + devfn * 4096
    identity = qmp.words(base, 1, 4)[0]
    command = qmp.words(base + 4, 1, 4)[0] & 0xFFFF
    return {"vendor": identity & 0xFFFF, "device": identity >> 16,
            "command": command, "bus_master": bool(command & 0x4)}


E1000_VENDOR_DEVICE = (0x8086, 0x100E)
E1000_REGISTERS = {"status": 0x08, "rctl": 0x100, "rdbal": 0x2800, "rdlen": 0x2808,
                   "rdh": 0x2810, "rdt": 0x2818}


def e1000_receiver(qmp, devfn):
    """The e1000's receive registers, read from outside the guest through BAR0.

    Only the custody runs ask for this. Reading the card's registers is also an access
    to the card, and QEMU's e1000 model delivers a frame waiting for it only once the
    card is accessed; after its owner dies nothing else touches it.
    """
    base = PCIE_ECAM + devfn * 4096
    bar = qmp.words(base + 0x10, 1, 4)[0] & ~0xF
    if not bar:
        return None
    state = {name: qmp.words(bar + offset, 1, 4)[0] for name, offset in E1000_REGISTERS.items()}
    state["receiver_enabled"] = bool(state["rctl"] & 0x2)
    return state


def interrupt_state(qmp, devfn, bar, trace):
    """EDU's interrupt status, its MSI and INTx settings, and the number of its
    interrupt messages seen so far, all read from outside the guest.
    """
    base = PCIE_ECAM + devfn * 4096
    command = qmp.words(base + 4, 1, 4)[0] & 0xFFFF
    state = {"status": qmp.words(bar + EDU_IRQ_STATUS, 1, 4)[0],
             "intx_disabled": bool(command & 0x400), "msi_enabled": False, "msi_writes": 0}
    pointer = qmp.words(base + 0x34, 1, 4)[0] & 0xFC
    for _ in range(48):
        if not pointer:
            break
        header = qmp.words(base + pointer, 1, 4)[0]
        if header & 0xFF == CAPABILITY_MSI:
            control = header >> 16
            data = qmp.words(base + pointer + (12 if control & 0x80 else 8), 1, 4)[0] & 0xFFFF
            state["msi_enabled"] = bool(control & 1)
            with open(trace, encoding="ascii", errors="replace") as lines:
                state["msi_writes"] = sum(
                    1 for found in map(MSI_WRITE.match, lines)
                    if found and int(found.group(1), 16) == data)
            break
        pointer = (header >> 8) & 0xFC
    return state


def keep_interrupt_lines(trace):
    """The MSI trace event logs every device write; keep only the interrupt ones."""
    kept = trace.with_name(trace.name + ".kept")
    with open(trace, encoding="ascii", errors="replace") as source, \
         open(kept, "x", encoding="ascii", errors="replace") as target:
        target.writelines(line for line in source
                          if not line.startswith("memory_region_ops_write") or MSI_WRITE.match(line))
    kept.replace(trace)


def page_access(qmp, context, address):
    """Return what the device page tables currently permit at one device address."""
    if not context.get("translation_enabled") or context.get("translation_type") == 2:
        return "unrestricted"
    if not context.get("present"):
        return "-"
    if context.get("translation_type") != 0 or context.get("address_width") not in (1, 2):
        return "unsupported"
    table = context["second_level_table"]
    permitted = 3
    for level in range(context["address_width"] + 2, 0, -1):
        shift = 12 + 9 * (level - 1)
        entry = qmp.words(table + ((address >> shift) & 0x1FF) * 8, 1, 8)[0]
        permitted &= entry & 3
        if not permitted:
            return "-"
        if level == 1 or entry & 0x80:
            break
        table = entry & 0x000FFFFFFFFFF000
    return {1: "r", 2: "w", 3: "rw"}[permitted]


def inspect(qmp, match, pages_dir, ordinal, pool, trace=None, fault_trace=None,
            receiver=False):
    sequence, name, devfn, bar, pages = match.groups()
    record = {"seq": int(sequence), "ordinal": ordinal, "name": name,
              "devfn": int(devfn, 16), "bar": int(bar, 16), "pages": []}
    if pages == "pool":
        if pool is None:
            raise ValueError("pool checkpoint before the pool was announced")
        record["devfn"], record["bar"] = pool["devfn"], pool["bar"]
        # The leased pages followed by the sentinel and the canary.
        addresses = [pool["base"] + index * PAGE_BYTES for index in range(pool["pages"] + 2)]
    else:
        addresses = [] if pages == "none" else [int(item, 16) for item in pages.split(",")]
    qmp.call("stop")
    if fault_trace is not None:
        # Where the VT-d trace stood when the machine stopped, so the judge can
        # place each refused device access between two checkpoints.
        try:
            with open(fault_trace, "rb") as lines:
                record["vtd_lines"] = sum(1 for _ in lines)
        except FileNotFoundError:
            record["vtd_lines"] = 0
    try:
        record["context"] = context_entry(qmp, record["devfn"])
        record["pci"] = pci_function(qmp, record["devfn"])
        if receiver and (record["pci"]["vendor"], record["pci"]["device"]) == E1000_VENDOR_DEVICE:
            record["receiver"] = e1000_receiver(qmp, record["devfn"])
        if record["bar"]:
            command = qmp.words(record["bar"] + EDU_COMMAND, 1, 4)[0]
            record["engine_running"] = bool(command & 1)
        if trace is not None and record["bar"]:
            record["interrupt"] = interrupt_state(qmp, record["devfn"], record["bar"], trace)
        if pages == "pool":
            record["access"] = [page_access(qmp, record["context"], address)
                                for address in addresses]
        for index, address in enumerate(addresses):
            if address % PAGE_BYTES:
                raise ValueError("checkpoint page is not aligned")
            filename = f"{ordinal:05d}-{name}-{index}.bin"
            qmp.call("pmemsave", val=address, size=PAGE_BYTES,
                     filename=str(pages_dir / filename))
            record["pages"].append({"address": address, "file": f"pages/{filename}"})
    finally:
        qmp.call("cont")
    return record


def run(image, run_dir, accel, seconds, abort_pattern=None, edu_count=1, wire=False,
        interrupts=False, receiver=False):
    """Return the emulator exit status. Evidence is written below run_dir.

    With wire, the guest gets an e1000 and the host sends it numbered frames from
    the moment the scenario starts (proof/qnx_wire.py). With interrupts, the
    device's interrupt messages are traced and its interrupt state is recorded at
    each checkpoint.
    """
    run_dir = run_dir.resolve()
    pages_dir = run_dir / "pages"
    pages_dir.mkdir(mode=0o700)
    socket_dir = tempfile.mkdtemp(prefix="fwq-")
    socket_path = os.path.join(socket_dir, "qmp")
    environment = dict(
        os.environ, QNX_IFS=str(Path(image).resolve()), QNX_DISK="", QNX_RAM_MIB="192",
        QNX_ACCEL=accel, QNX_TIMEOUT_SECONDS=str(seconds), QNX_QMP_SOCKET=socket_path,
        QNX_VTD_TRACE=str(run_dir / "vtd.log"), QNX_EDU_COUNT=str(edu_count),
    )
    trace = run_dir / "vtd.log" if interrupts else None
    if interrupts:
        environment["QNX_MSI_TRACE"] = "1"
    sender = WireSender(run_dir / "wire.log") if wire else None
    if sender is not None:
        environment["QNX_NIC_PORTS"] = sender.ports
    launcher = Path(__file__).resolve().parent.parent / "scripts" / "run-qnx.sh"
    abort = re.compile(abort_pattern) if abort_pattern else None
    qmp = None
    pool = None
    count = 0
    process = subprocess.Popen(["bash", str(launcher)], env=environment,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    try:
        started = time.monotonic()
        with open(run_dir / "serial.log", "xb") as raw, \
             open(run_dir / "timeline.log", "x", encoding="ascii", errors="replace") as timeline, \
             open(run_dir / "serial-text.log", "x", encoding="ascii", errors="replace") as text, \
             open(run_dir / "checkpoints.jsonl", "x", encoding="ascii") as records:
            while True:
                line = process.stdout.readline(MAX_LINE)
                if not line:
                    break
                raw.write(line)
                raw.flush()
                clean = line.decode("ascii", "replace").replace("\r", "")
                text.write(clean)
                text.flush()
                # Host arrival times, for diagnosing stalls. Never used in verdicts.
                timeline.write(f"{time.monotonic() - started:9.3f} {clean}")
                timeline.flush()
                if sender is not None and clean.startswith("FW_TEST scenario "):
                    sender.begin()
                match = CHECKPOINT.fullmatch(clean.rstrip("\n"))
                announced = POOL.fullmatch(clean.rstrip("\n"))
                if announced:
                    pool = {"devfn": int(announced.group(1), 16),
                            "bar": int(announced.group(2), 16),
                            "base": int(announced.group(3), 16),
                            "pages": int(announced.group(4))}
                if match:
                    count += 1
                    if count > MAX_CHECKPOINTS:
                        raise RuntimeError("checkpoint limit exceeded")
                    if qmp is None:
                        qmp = Qmp(socket_path)
                    record = inspect(qmp, match, pages_dir, count, pool, trace,
                                     run_dir / "vtd.log" if wire else None, receiver)
                    records.write(json.dumps(record, sort_keys=True) + "\n")
                    records.flush()
                    process.stdin.write(f"FW_GO {record['seq']}\n".encode())
                    process.stdin.flush()
                elif abort and abort.search(clean):
                    process.terminate()
                    break
        return process.wait(timeout=seconds + 15)
    finally:
        if sender is not None:
            sender.stop()
        if process.poll() is None:
            process.kill()
            process.wait()
        if trace is not None and trace.exists():
            keep_interrupt_lines(trace)
        if qmp is not None:
            qmp.socket.close()
        if os.path.exists(socket_path):
            os.unlink(socket_path)
        os.rmdir(socket_dir)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("run_dir", type=Path, help="existing empty private directory")
    parser.add_argument("--accel", choices=("tcg", "kvm"),
                        default=os.environ.get("QNX_ACCEL", "tcg"))
    parser.add_argument("--seconds", type=int, default=90)
    parser.add_argument("--abort-pattern")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 300:
        parser.error("--seconds must be from 1 through 300")
    os.umask(0o077)
    try:
        return run(args.image, args.run_dir, args.accel, args.seconds, args.abort_pattern)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"harness: {error}", file=sys.stderr)
        return 70


if __name__ == "__main__":
    raise SystemExit(main())
