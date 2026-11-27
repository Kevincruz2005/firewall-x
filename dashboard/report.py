"""Render the local evidence report without a web server or client dependencies."""

from html import escape


STYLES = """
:root { color-scheme: light dark; font: 16px/1.5 system-ui, sans-serif; }
body { margin: 0 auto; max-width: 76rem; padding: 2rem clamp(1rem, 4vw, 3rem); }
h1, h2 { line-height: 1.2; }
h1 { font-size: clamp(2rem, 5vw, 3rem); margin: 0 0 1rem; }
h2 { margin-top: 2rem; }
.status { border-inline-start: .25rem solid #b26b0c; padding: .6rem 1rem; }
.overflow { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; text-align: left; }
th, td { border-bottom: 1px solid GrayText; padding: .7rem; vertical-align: top; }
thead th { background: Canvas; }
td:last-child { white-space: nowrap; }
nav { display: flex; flex-wrap: wrap; gap: .5rem 1rem; margin: 1.5rem 0; }
"""


def render_html(report):
    suite = report["host_suite"]
    if suite:
        failed = sum(row["host"]["failed"] for row in report["scenarios"] if row["host"])
        failure_label = "failure" if failed == 1 else "failures"
        host_summary = (
            f"{suite['trials']:,} host trials at seed {suite['seed']:,}. "
            f"{failed:,} {failure_label}. {report['host_scope']}"
        )
    else:
        host_summary = "Host trial data is unavailable."

    rows = []
    for row in report["scenarios"]:
        host = row["host"]
        outcome = f"{host['passed']} passed, {host['failed']} failed" if host else "No host coverage"
        rows.append(
            f'<tr><th scope="row">{escape(row["scenario"])}</th>'
            f'<td>{escape(row["required_outcome"])}</td>'
            f'<td>{escape(row["native_label"])}</td><td>{escape(outcome)}</td></tr>'
        )

    baselines = "\n".join(
        f'<li>{escape(row["name"])} · {escape(row["availability"])}</li>'
        for row in report["baselines"]
    )
    deployment = ""
    if report["qnx_deployment"]:
        rows_deployment = "\n".join(
            f'<tr><th scope="row">{escape(row["id"].capitalize())} withheld</th>'
            f'<td>{escape(row["status"].capitalize())} {escape(row["label"])}'
            f'{("<br>" + escape(row["cpu_backing"])) if row["cpu_backing"] else ""}</td>'
            f'<td>{escape(row["serial_log"])}'
            f'<details><summary>SHA-256</summary><code>{escape(row["serial_sha256"])}</code></details></td></tr>'
            for row in report["qnx_deployment"]
        )
        deployment = f"""
  <h2>QNX service verification</h2>
  <p>QNX 8.0 verified resource-manager IPC, process security and driver lifecycle.
    The device backend was simulated [HOST-SIM]. Hardware DMA enforcement remains unresolved.</p>
  <div class="overflow" tabindex="0" role="region" aria-label="QNX service runs">
    <table aria-label="QNX service runs">
      <thead><tr><th scope="col">Simulated device check</th><th scope="col">Service result</th>
        <th scope="col">Raw QNX serial log</th></tr></thead>
      <tbody>{rows_deployment}</tbody>
    </table>
  </div>
"""
    return f"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FIREWALL X fault matrix</title>
<style>{STYLES}</style>
<main>
  <h1>FIREWALL X fault matrix</h1>
  <p class="status"><strong>Release {escape(report['release_status'])}.</strong>
    {escape(report['native_reason'])}</p>
  <p>{escape(host_summary)}</p>
  <nav aria-label="Evidence exports">
    <a href="fault_matrix.json">JSON report</a>
    <a href="fault_matrix.csv">CSV report</a>
  </nav>
  {deployment}
  <h2 id="scenarios">Required scenarios</h2>
  <div class="overflow" tabindex="0" role="region" aria-labelledby="scenarios">
    <table aria-labelledby="scenarios">
      <thead><tr><th scope="col">Scenario</th><th scope="col">Required outcome</th>
        <th scope="col">Native evidence</th><th scope="col">[HOST-SIM]</th></tr></thead>
      <tbody>{"".join(rows)}</tbody>
    </table>
  </div>
  <h2>Baseline evidence</h2>
  <ol>{baselines}</ol>
</main>
</html>
"""
