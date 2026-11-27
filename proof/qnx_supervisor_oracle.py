"""Check native IPC and process events independently of the QNX supervisor."""

import argparse
import json
import re
from hashlib import sha256
from pathlib import Path


CASES = ("hardware", "replacement", "revocation", "quiescence", "end")
MAX_SERIAL_BYTES = 128 * 1024


def generation_events(lines, start, generation, token, normal, deployed):
    if start >= len(lines):
        raise ValueError(f"missing generation {generation} spawn")
    match = re.fullmatch(rf"FW spawn generation={generation} pid=([1-9][0-9]*)", lines[start])
    if match is None:
        raise ValueError(f"missing generation {generation} spawn")
    pid = match.group(1)
    expected = [f"FW spawn generation={generation} pid={pid}"]
    if deployed:
        expected.append("FW_TEST driver uid=48001 gid=48001 signal_supervisor=denied public_channel=denied")
    else:
        expected.append("FW_TEST outsider denied")
    expected.extend([
        f"FW attached generation={generation} pid={pid}",
        "FW_TEST other_connection denied",
    ])
    if deployed:
        expected.append("FW_TEST device unavailable")
    expected.append(f"FW_TEST valid_and_invalid_requests generation={generation} token={token}")
    if deployed and not normal:
        expected.append("FW_TEST reused_descriptor denied")
    expected.extend([
        f"FW exit generation={generation} pid={pid} "
        + ("kind=normal signal=0" if normal else "kind=unexpected signal=9") + " notice=pulse",
        f"FW quarantined generation={generation} held=1",
        f"FW held generation={generation} token={token} submitted=1 completed={int(normal)}",
    ])
    if lines[start:start + len(expected)] != expected:
        raise ValueError(f"generation {generation} lifecycle or held lease disagrees with the fixture")
    return start + len(expected)


def simulated_checks(generation):
    return [
        f"FW verified generation={generation} check={check} backend=simulated"
        for check in ("revocation", "quiescence")
    ]


def verify_service_policy(lines, pid_marker):
    start = lines.index(pid_marker) + 1
    finish = lines.index("FW_TEST policy_inspection=0", start)
    listing = lines[start:finish]
    pid = pid_marker.split("=", 1)[1]
    if (len(listing) < 3 or not re.fullmatch(r"pid\s+name", listing[0])
            or not re.fullmatch(rf"{pid}\s+proc/boot/fw-qnx-supervisor", listing[1])):
        raise ValueError("QNX ability listing did not identify the held supervisor")

    abilities = {}
    for line in listing[2:]:
        entry = re.fullmatch(r"([\w/.-]+)\s+(\*?[RD-][ND-][L-][I-])(?:\s+(.+))?", line)
        if entry is None or entry[1] in abilities:
            raise ValueError("malformed QNX ability listing")
        abilities[entry[1]] = (entry[2], entry[3])
    image_range = "-N(4194304 - 5242879)"
    expected = {
        "spawn": ("RNL-", None),
        "spawn_setuid": ("RNL-", "-N(48001)"),
        "spawn_setgid": ("RNL-", "-N(48001)"),
        "wait": ("RNL-", None),
        "settypeid": ("RNL-", "-N(0)"),
        "prot_exec": ("RNLI", image_range),
        "map_fixed": ("RNLI", image_range),
    }
    nonroot = {name: value for name, value in abilities.items() if value[0].lstrip("*")[1] == "N"}
    locked_denials = (
        "pathspace", "public_channel", "signal", "io", "mem_phys", "interrupt",
        "able_priv", "xprocess_debug", "prot_write_and_exec", "untrusted_exec", "eol",
    )
    if (nonroot != expected or abilities.get("setuid") != ("R-L-", "R-(48000)")
            or any(abilities.get(name) != ("--LI", None) for name in locked_denials)):
        raise ValueError("active QNX supervisor abilities exceed the deployment policy")


def verify_backing(lines, hold, policy_pid):
    hardware = lines.index("FW_TEST case=hardware")
    replacement = lines.index("FW_TEST case=replacement", hardware + 1)
    hold_start = lines.index(f"FW_TEST case={hold}", replacement + 1)
    end = lines.index("FW_TEST case=end", hold_start + 1)
    def markers(start, stop):
        return [line for line in lines[start:stop] if line.startswith("FW_BACKING ")]

    allocated = "FW_BACKING allocated bytes=4096"
    if markers(hardware, replacement) or markers(replacement, hold_start) != [allocated, "FW_BACKING released"]:
        raise ValueError("expected backing allocation and verified-case cleanup")

    pid = policy_pid.split("=", 1)[1]
    before = f"FW_BACKING before pid={pid} status=0"
    after = f"FW_BACKING after pid={pid}"
    inspected = "FW_BACKING inspected=0"
    if markers(hold_start, end) != [allocated, before, after, inspected]:
        raise ValueError("expected a retained backing allocation and two QNX mapping inspections")

    def mapping(start, stop):
        listing = lines[lines.index(start, hold_start) + 1:lines.index(stop, hold_start)]
        if not any(re.match(rf"{pid}\s+\d+\s+proc/boot/fw-qnx-supervisor\s", line) for line in listing):
            raise ValueError("QNX mapping listing did not identify the held supervisor")
        matches = [
            match.groups()
            for line in listing
            if (match := re.fullmatch(r"Mapped Phys Memory\s+@([0-9a-f]+)\s+\(\s*([0-9a-f]+)\)\s+4096\s+S", line))
        ]
        if len(matches) != 1 or any(int(address, 16) % 4096 for address in matches[0]):
            raise ValueError("QNX mapping listing did not contain one aligned shared backing page")
        return matches[0]

    if mapping(before, after) != mapping(after, inspected):
        raise ValueError("CPU or physical address changed while the driver generation was quarantined")


def verify(serial, deployment_hold=None, *, require_backing=False):
    with serial.open("rb") as stream:
        content = stream.read(MAX_SERIAL_BYTES + 1)
    if len(content) > MAX_SERIAL_BYTES:
        raise ValueError("supervisor serial output exceeds size limit")
    serial_lines = [line.strip() for line in content.decode("ascii", errors="replace").splitlines()]
    if not any(re.fullmatch(r"QNX 8\.0(?:\.[0-9]+)?", line) for line in serial_lines):
        raise ValueError("missing QNX 8.0 guest identity")
    cases = {}
    current = None
    for line in serial_lines:
        if line.startswith("FW_TEST case="):
            current = line.removeprefix("FW_TEST case=")
            if current in cases:
                raise ValueError(f"duplicate case {current}")
            cases[current] = []
        elif line.startswith(("FW ", "FW_TEST ")):
            if current is None:
                raise ValueError("evidence appeared before the case marker")
            cases[current].append(line)
    deployed = deployment_hold is not None
    check_backing = deployed and (require_backing or any(line.startswith("FW_BACKING ") for line in serial_lines))
    expected_cases = ("hardware", "replacement", deployment_hold, "end") if deployed else CASES
    if tuple(cases) != expected_cases or cases["end"]:
        raise ValueError("missing, unexpected or reordered supervisor cases")

    absent = ["FW_TEST endpoint_absent=0"] if deployed else []
    outsider = ["FW_TEST same_uid_outsider denied", "FW_TEST outsider_exit=0"] if deployed else []
    service = ["FW service path=/dev/firewall uid=48000 gid=48000 driver_uid=48001 driver_gid=48001"] if deployed else []
    if cases["hardware"] != ["FW backend=hardware status=unavailable", "FW_TEST hardware_exit=2"] + absent:
        raise ValueError("hardware mode did not refuse to start")

    replacement = cases["replacement"]
    prefix = ["FW backend=simulated verification=verified"] + service
    if replacement[:len(prefix)] != prefix:
        raise ValueError("replacement case requires the explicit simulated backend")
    first = generation_events(replacement, len(prefix), 1, 1, False, deployed)
    restart = simulated_checks(1) + [
        "FW reclaimable generation=1 backend=simulated",
        "FW restarting retired=1 generation=2",
    ]
    if replacement[first:first + len(restart)] != restart:
        raise ValueError("replacement started before the simulated verification completed")
    second = generation_events(replacement, first + len(restart), 2, 2, True, deployed)
    if replacement[second:] != simulated_checks(2) + [
        "FW reclaimable generation=2 backend=simulated", "FW_TEST supervisor_exit=0"
    ] + outsider + absent:
        raise ValueError("orderly replacement termination did not complete its checks")

    for reason in expected_cases[2:-1]:
        lines = cases[reason]
        prefix = [f"FW backend=simulated verification={reason}-unverified"] + service
        if lines[:len(prefix)] != prefix:
            raise ValueError(f"missing simulated {reason} refusal case")
        end = generation_events(lines, len(prefix), 1, 1, False, deployed)
        verified = simulated_checks(1)[:1] if reason == "quiescence" else []
        hold = verified + [
            f"FW failed_safe generation=1 held=1 reason={reason}",
            "FW retained generation=1 token=1",
            "FW_TEST hold_alive=0",
        ]
        if lines[end:end + len(hold)] != hold:
            raise ValueError(f"{reason} hold did not retain its lease and keep the supervisor alive")
        audit = lines[end + len(hold):]
        if deployed:
            if (len(audit) != 2 or re.fullmatch(r"FW_TEST policy_pid=[1-9][0-9]*", audit[0]) is None
                    or audit[1] != "FW_TEST policy_inspection=0"):
                raise ValueError("missing independent QNX ability inspection")
            verify_service_policy(serial_lines, audit[0])
            if check_backing:
                verify_backing(serial_lines, reason, audit[0])
        elif audit:
            raise ValueError("unexpected local supervisor output during hold")

    result = {
        "passed": True,
        "qnx_ipc_and_process_lifecycle": "observed in QNX 8.0",
        "device_backend": "simulated",
        "hardware_dma_enforcement": "unavailable",
        "transport": "resource-manager" if deployed else "local-channel",
        "verified_cases": list(expected_cases[:-1]),
    }
    if deployed:
        result["service_abilities"] = "verified with QNX pidin"
        result["serial_sha256"] = sha256(content).hexdigest()
    if check_backing:
        result["cpu_backing"] = "QNX mapping unchanged across driver death and failed-safe hold"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", type=Path)
    parser.add_argument("deployment_hold", nargs="?", choices=("revocation", "quiescence"))
    parser.add_argument("--require-backing", action="store_true")
    args = parser.parse_args()
    if args.require_backing and args.deployment_hold is None:
        parser.error("--require-backing requires a deployment hold case")
    try:
        result = verify(args.serial, args.deployment_hold, require_backing=args.require_backing)
    except (OSError, ValueError) as error:
        print(json.dumps({"passed": False, "error": str(error)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
