#!/usr/bin/env python3
"""Render the submission gallery images into build/devpost/ with headless Chrome.

  scripts/devpost-images.py            architecture only (no measured results)
  scripts/devpost-images.py <run-dir>  also the results chart and the silent-failure
                                       comparison, every number read from the run

Images that carry measured results are for use only once their release is approved.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "build/devpost"


def chrome():
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit("needs google-chrome or chromium for headless rendering")


def render(source, target, width, height, scale=2, fragment=""):
    with tempfile.TemporaryDirectory() as profile:
        # Light theme: Devpost shows gallery images on a white page.
        subprocess.run([chrome(), "--headless=new", "--disable-gpu", "--no-sandbox",
                        "--hide-scrollbars", f"--user-data-dir={profile}",
                        "--blink-settings=preferredColorScheme=1",
                        f"--force-device-scale-factor={scale}",
                        f"--window-size={width},{height}", f"--screenshot={target}",
                        source.resolve().as_uri() + fragment],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(target.relative_to(ROOT))


def verdict(run, scenario):
    return json.loads((run / scenario / "verdict.json").read_text(encoding="utf-8"))


def passed(found, *names):
    checks = {check["name"]: check["passed"] for check in found["checks"]}
    missing = [name for name in names if not checks.get(name)]
    if missing or not found["passed"]:
        raise SystemExit(f"{found['definition']['id']}: {missing or 'verdict failed'}; not drawing it")


def silent_failures(run):
    matrix = json.loads((run / "matrix.json").read_text(encoding="utf-8"))
    policies = matrix["policies"]
    attach = policies["dynamic+attach-first,stray-write"]
    revoke = policies["dynamic+revoke-ineffective"]
    unenforced, ineffective = verdict(run, "unenforced-iommu"), verdict(run, "revoke-ineffective")
    passed(unenforced, "no-driver-was-admitted", "defect-confirmed-outside-the-guest")
    passed(ineffective, "failed-for-the-injected-reason", "all-leases-retained",
           "no-reclamation-and-no-replacement")
    commit = matrix["environment"]["commit"][:7]
    rows = [
        ("Device attached before its first mapping, which leaves it unrestricted on the "
         "tested SMMUMAN build", "real defect",
         f"Ran {attach['generations_with_unrestricted_device']} driver generations with the "
         "device unrestricted; a stray device write hit a page that was never mapped"
         if attach["runs_with_canary_corrupted"] else
         f"Ran {attach['generations_with_unrestricted_device']} driver generations with the "
         "device unrestricted",
         "Its probe found the device unrestricted. Admitted no driver; held in FAILED_SAFE"),
        ("Revocation reports success and removes nothing", "synthetic injection",
         f"Handed out buffers the device could still reach in "
         f"{revoke['generations_with_pool_reachable_before_grant']} of "
         f"{revoke['recovery_trials']} recoveries",
         "Its probe found the device still had access. Kept every lease in FAILED_SAFE; "
         "no replacement"),
    ]
    body = "".join(
        f"<tr><th>{escape(what)}<span>{escape(kind)}</span></th><td class=c>{escape(c)}</td>"
        f"<td class=f>{escape(f)}</td></tr>" for what, kind, c, f in rows)
    return f"""<!DOCTYPE html><meta charset=utf-8><style>
body{{margin:0;background:#fff;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#191919}}
main{{padding:40px 44px}} h1{{font-size:30px;margin:0 0 6px}} p{{margin:0 0 26px;color:#666;font-size:18px}}
table{{border-collapse:separate;border-spacing:0 12px;width:100%;font-size:18px;line-height:1.4}}
thead th{{text-align:left;color:#666;font-weight:600;font-size:15px;padding:0 18px}}
tbody th{{text-align:left;font-weight:600;width:34%;padding:18px;background:#f6f6f6;border-radius:10px 0 0 10px;vertical-align:top}}
tbody th span{{display:block;font-weight:400;color:#666;font-size:15px;margin-top:6px}}
td{{padding:18px;vertical-align:top;width:33%}} td.c{{background:#fdf1f1}}
td.f{{background:#eef5ff;border-radius:0 10px 10px 0;font-weight:600}}
footer{{color:#666;font-size:14px;margin-top:10px}}
</style><main><h1>Where a strong baseline and FIREWALL X differ</h1>
<p>Baseline C unmaps and drains, and ties FIREWALL X when every mechanism works. When one fails without saying so:</p>
<table><thead><tr><th>Silent failure</th><th>Baseline C: dynamic unmap-and-drain</th><th>FIREWALL X</th></tr></thead>
<tbody>{body}</tbody></table>
<footer>[NATIVE-HW-EMULATED] QNX 8.0 on QEMU q35 with emulated VT-d; full run at {commit}, judged from the host.
Drawn by scripts/devpost-images.py from the run's matrix.json and verdicts.</footer></main>"""


def main():
    if len(sys.argv) > 2:
        raise SystemExit(__doc__)
    OUT.mkdir(parents=True, exist_ok=True)
    render(ROOT / "docs/architecture.svg", OUT / "architecture.png", 1500, 960)
    if len(sys.argv) == 2:
        run = Path(sys.argv[1])
        subprocess.run([sys.executable, str(ROOT / "scripts/results-chart.py"), str(run)], check=True)
        render(ROOT / "docs/results-light.svg", OUT / "results.png", 760, 330)
        page = OUT / "silent-failures.html"
        page.write_text(silent_failures(run), encoding="utf-8")
        render(page, OUT / "silent-failures.png", 1500, 470)
    # Views of docs/replay.html, which make replay builds from the published runs.
    for view, step in (("crash", 6), ("crash", 3), ("silent", 3), ("nic", 4), ("dropin", 4)):
        # 1875x1250 CSS pixels at 0.8 is still a 1500x1000 image, with the whole step in view.
        render(ROOT / "docs/replay.html", OUT / f"replay-{view}-{step}.png", 1875, 1250, scale=0.8,
               fragment=f"#{view}-{step}")


if __name__ == "__main__":
    main()
