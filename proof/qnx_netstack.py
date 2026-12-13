"""Run and judge the stock network stack scenario.

    source ~/qnx800/qnxsdp-env.sh
    make test-native-netstack
    python3 -m proof.qnx_netstack --verify DIR     # recompute, compare, write nothing

QNX's own network stack (io-sock with its devs-em driver, unmodified from the SDP)
owns QEMU's e1000 and uses SMMUMAN through the documented qnx.smmu tunable. The host
sends a numbered frame every 0.4 s. The stack is killed; unguarded runs show where
the card writes the frames that arrive afterwards, guarded runs start the same
command under fw-qnx-guardian.

The host looks twice, with the machine paused only while it reads: when the stack
is ready, and two seconds after the kill. Each look records the card's command
register and receive registers, the receive ring, the VT-d context entry, and every
numbered frame found in guest memory (its address and its 60 bytes). Memory dumps
are scanned and deleted, never kept: they contain QNX's own binaries.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from proof import qnx_netstack_oracle as oracle
from proof.qnx_harness import Qmp, context_entry, pci_function, PCIE_ECAM
from proof.qnx_wire import WireSender, NUMBER, FRAME_BYTES

ROOT = Path(__file__).resolve().parent.parent
COUNTS = {"unguarded": 3, "guarded": 10}
RAM_MIB = 256
SECONDS = 150
HEADER = 14  # destination, source, EtherType before the tag
STOCK = ("sbin/io-sock", "lib/dll/devs-em.so", "lib/dll/mods-pci.so", "lib/dll/mods-phy.so",
         "sbin/smmuman", "sbin/pci-server")
REGISTERS = (("RCTL", 0x100), ("RDBAL", 0x2800), ("RDBAH", 0x2804), ("RDLEN", 0x2808),
             ("RDH", 0x2810), ("RDT", 0x2818))
MAX_DESCRIPTORS = 4096


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git(*command):
    return subprocess.run(["git", *command], cwd=ROOT, check=True, capture_output=True,
                          text=True, timeout=30).stdout.strip()


def catalogue():
    return [f"{mode}-{index:02d}" for mode, count in COUNTS.items()
            for index in range(1, count + 1)]


def find_card(qmp):
    for devfn in range(256):
        function = pci_function(qmp, devfn)
        if (function["vendor"], function["device"]) == oracle.CARD:
            return devfn, function
    raise RuntimeError("e1000 not found on bus 0")


def look(qmp, name, run_dir, sender):
    """Pause, read the card, its ring and every numbered frame in memory, resume."""
    qmp.call("stop")
    dump = run_dir / f".{name}-ram.bin"
    try:
        devfn, function = find_card(qmp)
        bar = qmp.words(PCIE_ECAM + devfn * 4096 + 0x10, 1, 4)[0] & ~0xF
        registers = {key: qmp.words(bar + offset, 1, 4)[0] for key, offset in REGISTERS}
        ring = registers["RDBAH"] << 32 | registers["RDBAL"]
        count = min(registers["RDLEN"] // 16, MAX_DESCRIPTORS)
        descriptors = qmp.words(ring, count * 2, 8) if count else []
        qmp.call("pmemsave", val=0, size=RAM_MIB << 20, filename=str(dump))
        memory = dump.read_bytes()
        frames = []
        for match in NUMBER.finditer(memory):
            start = match.start() - HEADER
            frames.append({"number": int(match.group(1)), "address": start,
                           "bytes": memory[start:start + FRAME_BYTES].hex()})
        record = {"name": name, "frames_sent": sender.sent, "devfn": devfn, "pci": function,
                  "registers": registers, "ring": ring,
                  "buffers": [descriptors[i] for i in range(0, len(descriptors), 2)],
                  "context": context_entry(qmp, devfn), "frames": frames}
    finally:
        if dump.exists():
            dump.unlink()
        qmp.call("cont")
    return record


def run(image, run_dir, accel):
    """Boot one image and record the looks. Returns the emulator's exit status."""
    socket_dir = tempfile.mkdtemp(prefix="fwn-")
    socket_path = os.path.join(socket_dir, "qmp")
    sender = WireSender(run_dir / "wire.log")
    environment = dict(
        os.environ, QNX_IFS=str(image), QNX_DISK="", QNX_RAM_MIB=str(RAM_MIB), QNX_ACCEL=accel,
        QNX_TIMEOUT_SECONDS=str(SECONDS), QNX_QMP_SOCKET=socket_path,
        QNX_VTD_TRACE=str(run_dir / "vtd.log"), QNX_NIC_PORTS=sender.ports)
    process = subprocess.Popen(["bash", str(ROOT / "scripts/run-qnx.sh")], env=environment,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    qmp = None
    try:
        started = time.monotonic()
        with open(run_dir / "serial-text.log", "x", encoding="ascii", errors="replace") as text, \
             open(run_dir / "timeline.log", "x", encoding="ascii", errors="replace") as timeline, \
             open(run_dir / "checkpoints.jsonl", "x", encoding="ascii") as records:
            for line in iter(lambda: process.stdout.readline(1 << 16), b""):
                clean = line.decode("ascii", "replace").replace("\r", "")
                if clean.startswith("vtd_"):
                    continue
                text.write(clean)
                text.flush()
                # Host arrival times, for diagnosing stalls. Never used in verdicts.
                timeline.write(f"{time.monotonic() - started:9.3f} {clean}")
                record = None
                if clean.startswith("FW_NET scenario "):
                    sender.begin()
                elif clean.startswith("FW_NET ready"):
                    qmp = Qmp(socket_path)
                    record = look(qmp, "ready", run_dir, sender)
                elif clean.startswith("FW_NET killing"):
                    # Set before the kill, so any frame that may arrive after it counts.
                    record = {"name": "marker", "frames_sent": sender.sent}
                elif clean.startswith("FW_NET killed") and qmp is not None:
                    record = look(qmp, "killed", run_dir, sender)
                if record is not None:
                    records.write(json.dumps(record, sort_keys=True) + "\n")
                    records.flush()
                    process.stdin.write(b"go\n")
                    process.stdin.flush()
        return process.wait(timeout=SECONDS + 15)
    finally:
        sender.stop()
        if process.poll() is None:
            process.kill()
            process.wait()
        if qmp is not None:
            qmp.socket.close()
        if os.path.exists(socket_path):
            os.unlink(socket_path)
        os.rmdir(socket_dir)


def judge_directory(directory, write=True):
    verdict = oracle.judge(directory)
    if (directory / "harness-error").exists():
        verdict["passed"] = False
        verdict["checks"].append({"name": "harness-completed", "passed": False,
                                  "detail": (directory / "harness-error").read_text()[:400]})
    if write:
        (directory / "verdict.json").write_text(json.dumps(verdict, indent=1) + "\n",
                                                encoding="ascii")
    return verdict


def execute(name, out, accel, artifacts):
    mode = name.rsplit("-", 1)[0]
    directory = out / name
    directory.mkdir(mode=0o700)
    (directory / "mode").write_text(mode + "\n", encoding="ascii")
    guardian = artifacts / "fw-qnx-guardian"
    target = Path(os.environ["QNX_TARGET"]) / "x86_64"
    provenance = {"guardian_sha256": digest(guardian), "commit": git("rev-parse", "HEAD"),
                  "modified_tracked_files": len(git("status", "--porcelain",
                                                    "--untracked-files=no").splitlines()),
                  "stock_sha256": {path: digest(target / path) for path in STOCK}}
    (directory / "provenance.json").write_text(json.dumps(provenance, indent=1) + "\n",
                                               encoding="ascii")
    image = directory / "netstack.ifs"
    environment = dict(os.environ, FIREWALL_NETSTACK_GUARDIAN=str(guardian),
                       FIREWALL_NETSTACK_CHECKS=str(ROOT / "qnx/tests/netstack.sh"),
                       FIREWALL_NETSTACK_MODE=str(directory / "mode"))
    try:
        subprocess.run(["mkifs", str(ROOT / "qnx/buildfiles/netstack.build"), str(image)],
                       env=environment, check=True, stdout=subprocess.DEVNULL, timeout=120)
        status = run(image.resolve(), directory, accel)
        (directory / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is a recorded result, not a crash.
        (directory / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="replace")
    finally:
        if image.exists():
            image.unlink()
    return judge_directory(directory)


def summary(verdicts, out):
    """Pass counts per mode, and every run judged as the other mode, which must fail."""
    result = {}
    for mode in COUNTS:
        runs = [verdict for verdict in verdicts if verdict["mode"] == mode]
        other = "unguarded" if mode == "guarded" else "guarded"
        rejected = sum(not oracle.judge(out / verdict["run"], claimed=other)["passed"]
                       for verdict in runs)
        result[mode] = {"runs": len(runs), "passed": sum(verdict["passed"] for verdict in runs),
                        "rejected_when_judged_as_" + other: rejected}
    return result


def verify(out):
    """Judge every recorded run again and compare with its recorded verdict."""
    problems = []
    found = sorted(path.parent for path in out.glob("*/mode"))
    if [d.name for d in found] != sorted(catalogue()):
        problems.append("runs do not match the catalogue")
    verdicts = []
    for directory in found:
        recomputed = json.loads(json.dumps(judge_directory(directory, write=False)))
        recorded = json.loads((directory / "verdict.json").read_text(encoding="ascii"))
        verdicts.append(recomputed)
        ok = recomputed["passed"] and recomputed == recorded
        if not ok:
            problems.append(f"{directory.name}: failed or differs from the record")
        print(f"{'ok  ' if ok else 'FAIL'} {directory.name}")
    recorded_summary = json.loads((out / "summary.json").read_text(encoding="ascii"))
    totals = summary(verdicts, out)
    if totals != recorded_summary:
        problems.append("summary differs from the record")
    for mode, counts in totals.items():
        rejected = [value for key, value in counts.items() if key.startswith("rejected_")]
        if rejected != [counts["runs"]]:
            problems.append(f"{mode}: a run passed when judged as the other mode")
    print(json.dumps(totals))
    for problem in problems:
        print(problem)
    print("VERIFIED" if not problems else "NOT VERIFIED")
    print("scope: Recomputed from the recorded looks under the judge in this repository, "
          "without QNX. It does not prove the evidence came from a real run.")
    return 1 if problems else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="kvm")
    parser.add_argument("--jobs", type=int, default=3, choices=range(1, 5))
    parser.add_argument("--only", help="comma-separated run names, for development")
    parser.add_argument("--artifacts", type=Path, default=ROOT / "build/qnx")
    arguments = parser.parse_args()
    os.umask(0o077)
    if arguments.verify:
        return verify(arguments.verify.resolve())
    if "QNX_TARGET" not in os.environ:
        parser.error("source the QNX SDP environment first")
    names = catalogue()
    if arguments.only:
        wanted = arguments.only.split(",")
        if not set(wanted) <= set(names):
            parser.error("unknown run name")
        names = wanted
    if arguments.out:
        out = arguments.out.resolve()
        out.mkdir(mode=0o700, parents=True)
    else:
        logs = ROOT / "evidence/raw-local"
        logs.mkdir(parents=True, exist_ok=True)
        out = Path(tempfile.mkdtemp(prefix="qnx-netstack.", dir=logs))
    artifacts = arguments.artifacts.resolve()
    environment = {"qemu": subprocess.run(["qemu-system-x86_64", "--version"], check=True,
                                          capture_output=True, text=True).stdout.splitlines()[0],
                   "accel": arguments.accel}
    (out / "environment.json").write_text(json.dumps(environment, indent=1) + "\n",
                                          encoding="ascii")
    print(f"Private QNX stock network stack evidence in {out}", flush=True)
    with concurrent.futures.ProcessPoolExecutor(max_workers=arguments.jobs) as pool:
        verdicts = list(pool.map(execute, names, [out] * len(names),
                                 [arguments.accel] * len(names), [artifacts] * len(names)))
    totals = summary(verdicts, out)
    (out / "summary.json").write_text(json.dumps(totals, indent=1) + "\n", encoding="ascii")
    for verdict in verdicts:
        print(f"{'ok  ' if verdict['passed'] else 'FAIL'} {verdict['run']} "
              f"{json.dumps(verdict['measurements'])[:300]}")
        for check in verdict["checks"]:
            if not check["passed"]:
                print(f"   failed {check['name']}: {str(check.get('detail', ''))[:300]}")
    print(json.dumps(totals))
    return 0 if all(verdict["passed"] for verdict in verdicts) else 1


if __name__ == "__main__":
    sys.exit(main())
