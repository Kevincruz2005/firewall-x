"""Check native IPC and process events independently of the QNX supervisor."""

import argparse
import json
import re
from pathlib import Path


CASES = ("hardware", "replacement", "revocation", "quiescence", "end")
MAX_SERIAL_BYTES = 128 * 1024


def generation_events(lines, start, generation, token, normal):
    if start >= len(lines):
        raise ValueError(f"missing generation {generation} spawn")
    match = re.fullmatch(rf"FW spawn generation={generation} pid=([1-9][0-9]*)", lines[start])
    if match is None:
        raise ValueError(f"missing generation {generation} spawn")
    pid = match.group(1)
    expected = [
        f"FW spawn generation={generation} pid={pid}",
        "FW_TEST outsider denied",
        f"FW attached generation={generation} pid={pid}",
        "FW_TEST other_connection denied",
        f"FW_TEST valid_and_invalid_requests generation={generation} token={token}",
        f"FW exit generation={generation} pid={pid} "
        + ("kind=normal signal=0" if normal else "kind=unexpected signal=9") + " notice=pulse",
        f"FW quarantined generation={generation} held=1",
        f"FW held generation={generation} token={token} submitted=1 completed={int(normal)}",
    ]
    if lines[start:start + len(expected)] != expected:
        raise ValueError(f"generation {generation} lifecycle or held lease disagrees with the fixture")
    return start + len(expected)


def simulated_checks(generation):
    return [
        f"FW verified generation={generation} check={check} backend=simulated"
        for check in ("revocation", "quiescence")
    ]


def verify(serial):
    with serial.open("rb") as stream:
        content = stream.read(MAX_SERIAL_BYTES + 1)
    if len(content) > MAX_SERIAL_BYTES:
        raise ValueError("supervisor serial output exceeds size limit")
    lines = [line.strip() for line in content.decode("ascii", errors="replace").splitlines()]
    if not any(re.fullmatch(r"QNX 8\.0(?:\.[0-9]+)?", line) for line in lines):
        raise ValueError("missing QNX 8.0 guest identity")
    cases = {}
    current = None
    for line in lines:
        if line.startswith("FW_TEST case="):
            current = line.removeprefix("FW_TEST case=")
            if current in cases:
                raise ValueError(f"duplicate case {current}")
            cases[current] = []
        elif line.startswith(("FW ", "FW_TEST ")):
            if current is None:
                raise ValueError("evidence appeared before the case marker")
            cases[current].append(line)
    if tuple(cases) != CASES or cases["end"]:
        raise ValueError("missing, unexpected or reordered supervisor cases")
    if cases["hardware"] != ["FW backend=hardware status=unavailable", "FW_TEST hardware_exit=2"]:
        raise ValueError("hardware mode did not refuse to start")

    replacement = cases["replacement"]
    if replacement[:1] != ["FW backend=simulated verification=verified"]:
        raise ValueError("replacement case requires the explicit simulated backend")
    first = generation_events(replacement, 1, 1, 1, False)
    restart = simulated_checks(1) + [
        "FW reclaimable generation=1 backend=simulated",
        "FW restarting retired=1 generation=2",
    ]
    if replacement[first:first + len(restart)] != restart:
        raise ValueError("replacement started before the simulated verification completed")
    second = generation_events(replacement, first + len(restart), 2, 2, True)
    if replacement[second:] != simulated_checks(2) + [
        "FW reclaimable generation=2 backend=simulated", "FW_TEST supervisor_exit=0"
    ]:
        raise ValueError("orderly replacement termination did not complete its checks")

    for reason in ("revocation", "quiescence"):
        lines = cases[reason]
        if lines[:1] != [f"FW backend=simulated verification={reason}-unverified"]:
            raise ValueError(f"missing simulated {reason} refusal case")
        end = generation_events(lines, 1, 1, 1, False)
        verified = simulated_checks(1)[:1] if reason == "quiescence" else []
        if lines[end:] != verified + [
            f"FW failed_safe generation=1 held=1 reason={reason}",
            "FW retained generation=1 token=1",
            "FW_TEST hold_alive=0",
        ]:
            raise ValueError(f"{reason} hold did not retain its lease and keep the supervisor alive")

    return {
        "passed": True,
        "qnx_ipc_and_process_lifecycle": "observed in QNX 8.0",
        "device_backend": "simulated",
        "hardware_dma_enforcement": "unavailable",
        "verified_cases": list(CASES[:-1]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.serial)
    except (OSError, ValueError) as error:
        print(json.dumps({"passed": False, "error": str(error)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
