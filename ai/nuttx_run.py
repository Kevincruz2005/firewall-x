"""Boot QNX once with one build of the NuttX EDU driver and one scenario.

    python3 -m ai.nuttx_run PROGRAM SCENARIO RUN_DIR [--accel kvm|tcg]

Raw evidence (serial log, checkpoints, page dumps, VT-d trace) lands in
RUN_DIR, which must not exist. Judging is separate (ai.nuttx_oracle).
"""

import argparse
import os
import subprocess
from pathlib import Path

from proof import qnx_harness

ROOT = Path(__file__).resolve().parent.parent
ENDED = r"FW_TEST scenario_end"


def execute(program, scenario, run_dir, accel="kvm", seconds=60):
    run_dir = Path(run_dir)
    run_dir.mkdir(mode=0o700)
    (run_dir / "mode").write_text(scenario + "\n", encoding="ascii")
    (run_dir / "scenario").write_text(scenario + "\n", encoding="ascii")
    image = run_dir / "nuttx.ifs"
    environment = dict(os.environ, FIREWALL_NUTTX_PROGRAM=str(Path(program).resolve()),
                       FIREWALL_NUTTX_CHECKS=str(ROOT / "ai/nuttx/guest.sh"),
                       FIREWALL_NUTTX_MODE=str(run_dir / "mode"))
    try:
        subprocess.run(["mkifs", str(ROOT / "ai/nuttx/nuttx.build"), str(image)],
                       env=environment, check=True, stdout=subprocess.DEVNULL, timeout=120)
        status = qnx_harness.run(image, run_dir, accel, seconds, ENDED)
        (run_dir / "harness-status").write_text(f"{status}\n", encoding="ascii")
    except Exception as error:  # A harness failure is recorded, never raised.
        (run_dir / "harness-error").write_text(f"{type(error).__name__}: {error}\n",
                                               encoding="utf-8", errors="replace")
    finally:
        if image.exists():
            image.unlink()
    return run_dir


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", type=Path)
    parser.add_argument("scenario")
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    arguments = parser.parse_args()
    os.umask(0o077)
    execute(arguments.program, arguments.scenario, arguments.run_dir, arguments.accel)
    print(arguments.run_dir)


if __name__ == "__main__":
    main()
