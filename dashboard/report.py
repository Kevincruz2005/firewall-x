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
.bad { background: #b3261e; color: #fff; font-weight: 600; }
.access { display: block; font-size: .8rem; opacity: .75; }
pre { overflow-x: auto; font-size: .8rem; }
"""


POLICY_COLUMNS = (
    ("recovery_trials", "Recovery trials"),
    ("outstanding_at_death", "Transfer pending at death"),
    ("reuse_while_transfer_pending", "Reused while pending"),
    ("corrupted_reuse", "Reused buffers corrupted"),
    ("generations_with_pool_reachable_before_grant", "Pool reachable before grant"),
    ("generations_with_unrestricted_device", "Device unrestricted"),
    ("runs_with_canary_corrupted", "Runs with canary overwritten"),
)
PAGE_NAMES = ("Buffer 0", "Buffer 1", "Buffer 2", "Sentinel", "Canary")


def render_policies(native):
    head = "".join(f'<th scope="col">{escape(title)}</th>' for _, title in POLICY_COLUMNS)
    body = "".join(
        f'<tr><th scope="row">{escape(name)}</th>' +
        "".join(f"<td>{total[key]:,}</td>" for key, _ in POLICY_COLUMNS) + "</tr>"
        for name, total in sorted(native["policies"].items()))
    return f"""
  <h2 id="policies">Recovery policies over identical crash plans {escape(native['label'])}</h2>
  <p>unsafe is baseline (a), a negative control. static is baseline (b) and has no drain step.
    dynamic is baseline (c). Names after + are injected mechanism faults.</p>
  <div class="overflow" tabindex="0" role="region" aria-labelledby="policies">
    <table aria-labelledby="policies">
      <thead><tr><th scope="col">Policy</th>{head}</tr></thead><tbody>{body}</tbody>
    </table>
  </div>"""


def render_cell(page):
    marker, stale = (' class="bad"', " (stale)") if page["stale"] else ("", "")
    return (f'<td{marker}>{escape(page["content"])}{stale}'
            f'<span class="access">device: {escape(page["access"])}</span></td>')


def render_timeline(timeline):
    head = "".join(f'<th scope="col">{name}</th>' for name in PAGE_NAMES)
    body = []
    for row in timeline["rows"]:
        cells = "".join(render_cell(page) for page in row["pages"])
        pending = "yes" if row["transfer_pending"] else "no"
        body.append(f'<tr><th scope="row">{escape(row["checkpoint"])}</th><td>{pending}</td>{cells}</tr>')
    note = " Truncated to the first checkpoints." if timeline["truncated"] else ""
    name = escape(timeline["scenario"])
    events = escape("\n".join(timeline["events"]))
    return f"""
  <h3>{name}</h3>
  <div class="overflow" tabindex="0" role="region" aria-label="{name} memory">
    <table aria-label="{name} memory">
      <thead><tr><th scope="col">Checkpoint</th><th scope="col">DMA pending</th>{head}</tr></thead>
      <tbody>{"".join(body)}</tbody>
    </table>
  </div>
  <details><summary>Supervisor events.{note}</summary><pre>{events}</pre></details>"""


def render_native(report):
    native = report.get("native")
    if not native:
        return ""
    environment = native["environment"]
    sensitivity = "rejected both" if native["oracle_rejects_violations"] else "DID NOT reject both"
    failures = "".join(
        f'<li>{escape(item["id"])}: {escape(", ".join(c["name"] for c in item["failed_checks"]))}</li>'
        for item in native["scenarios"] if not item["passed"])
    failures = f"<h3>Failed scenarios</h3><ul>{failures}</ul>" if failures else ""
    timelines = "".join(render_timeline(item) for item in native["timelines"])
    return f"""
  <h2>Native run {escape(native['label'])}</h2>
  <p>QNX 8.0 under {escape(environment['qemu'])} with {escape(environment['accel'].upper())},
    commit <code>{escape(environment['commit'][:12])}</code>,
    {environment['modified_tracked_files']} modified tracked files.
    {len(native['scenarios'])} scenario boots, {native['protected_recovery_trials']:,} protected
    recovery trials. Relabelled as protected, the violating baseline runs were checked again and
    the judge {sensitivity}.</p>
  {failures}
  {render_policies(native)}
  <h2>Memory ownership, from paused-machine snapshots</h2>
  <p>Red cells hold an earlier generation's data after a later generation wrote that buffer.</p>
  {timelines}"""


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
        native = row["native_label"]
        if row["native_evidence"]:
            native = f"{row['native_status']} {native}: {', '.join(row['native_evidence'])}"
        rows.append(
            f'<tr><th scope="row">{escape(row["scenario"])}</th>'
            f'<td>{escape(row["required_outcome"])}</td>'
            f'<td>{escape(native)}</td><td>{escape(outcome)}</td></tr>'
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
    The device backend in these runs was simulated [HOST-SIM]; they say nothing about DMA.</p>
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
  {render_native(report)}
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
