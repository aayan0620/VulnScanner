"""Write scan results as JSON, Markdown or a standalone HTML report."""
from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import datetime, timezone

from .rules import Finding
from .nmap_scanner import ScanResult
from .scoring import SEVERITY_ORDER, HostRisk


def build_report(scan: ScanResult, findings: list[Finding], risks: list[HostRisk]) -> dict:
    return {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "nmap": {"version": scan.nmap_version, "command": scan.command,
                 "ports_scanned_per_host": scan.ports_scanned, "elapsed_seconds": scan.elapsed},
        "summary": {
            "hosts": len(scan.hosts),
            "open_ports": sum(len(h.open_services) for h in scan.hosts),
            "findings": len(findings),
            "by_severity": {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER},
            "overall_risk": max((r.score for r in risks), default=0.0),
        },
        "hosts": [
            {**asdict(r), "services": [s.to_dict() for s in h.open_services]}
            for r, h in zip(risks, scan.hosts)
        ],
        "findings": [f.to_dict() for f in findings],
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Network Vulnerability Scan Report", "",
        f"Generated {report['generated']} with Nmap {report['nmap']['version']}  ",
        f"Command: `{report['nmap']['command']}`", "",
        "## Summary", "",
        f"- Hosts scanned: {s['hosts']} ({report['nmap']['ports_scanned_per_host']} TCP ports each)",
        f"- Open ports: {s['open_ports']}",
        f"- Findings: {s['findings']} (" + ", ".join(f"{v} {k}" for k, v in s["by_severity"].items() if v) + ")",
        f"- Overall risk score: **{s['overall_risk']} / 10**", "",
        "## Hosts", "",
        "| Host | Risk | Severity | Open ports |", "|---|---|---|---|",
    ]
    for h in report["hosts"]:
        lines.append(f"| {h['address']} | {h['score']} | {h['severity']} | {_port_list(h)} |")
    lines += ["", "## Findings and recommended mitigations", ""]
    if not report["findings"]:
        lines.append("No findings.")
    for i, f in enumerate(report["findings"], 1):
        where = f"{f['host']}:{f['port']}" if f["port"] else f["host"]
        lines += [
            f"### {i}. [{f['severity'].upper()} {f['score']}] {f['title']}", "",
            f"- **Where:** {where} ({f['service']})",
            f"- **Rule:** {f['rule_id']} ({f['source']} check)",
            f"- **Evidence:** {f['evidence']}",
            f"- **Mitigation:** {f['mitigation']}",
        ]
        if f["references"]:
            lines.append("- **References:** " + ", ".join(f["references"]))
        lines.append("")
    return "\n".join(lines)


_COLORS = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#1d4ed8", "info": "#4b5563"}


def _port_list(host: dict) -> str:
    return ", ".join(f"{sv['port']}/{sv['name'] or '?'}" for sv in host["services"]) or "-"


def to_html(report: dict) -> str:
    e = html.escape
    s = report["summary"]
    badge = lambda sev, score: (f'<span class="b" style="background:{_COLORS[sev]}">'
                                f'{e(sev.upper())} {score}</span>')
    host_rows = "".join(
        f"<tr><td>{e(h['address'])}</td><td>{badge(h['severity'], h['score'])}</td>"
        f"<td>{e(_port_list(h))}</td></tr>"
        for h in report["hosts"])
    finding_rows = "".join(
        f"<tr><td>{badge(f['severity'], f['score'])}</td><td><b>{e(f['title'])}</b><br>"
        f"<small>{e(f['rule_id'])} · {e(f['source'])}</small></td>"
        f"<td>{e(f['host'])}{':' + str(f['port']) if f['port'] else ''}<br><small>{e(f['service'])}</small></td>"
        f"<td>{e(f['evidence'])}</td><td>{e(f['mitigation'])}</td></tr>"
        for f in report["findings"])
    counts = " ".join(badge(k, v) for k, v in s["by_severity"].items() if v)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Network Vulnerability Scan Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1100px;color:#111;padding:0 1rem}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}td,th{{border:1px solid #ddd;padding:.5rem;vertical-align:top;text-align:left}}
th{{background:#f3f4f6}}.b{{color:#fff;border-radius:4px;padding:2px 6px;font-size:.8rem;white-space:nowrap}}
.k{{display:flex;gap:2rem;margin:1rem 0}}.k div{{font-size:1.6rem;font-weight:600}}.k small{{display:block;font-size:.8rem;color:#555;font-weight:400}}
code{{background:#f3f4f6;padding:2px 4px}}
</style></head><body>
<h1>Network Vulnerability Scan Report</h1>
<p>Generated {e(report['generated'])} · Nmap {e(report['nmap']['version'])} · <code>{e(report['nmap']['command'])}</code></p>
<div class="k"><div>{s['overall_risk']}<small>overall risk / 10</small></div><div>{s['hosts']}<small>hosts</small></div>
<div>{s['open_ports']}<small>open ports</small></div><div>{s['findings']}<small>findings</small></div></div>
<p>{counts}</p>
<h2>Hosts</h2><table><tr><th>Host</th><th>Risk</th><th>Open ports</th></tr>{host_rows}</table>
<h2>Findings</h2><table><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Evidence</th><th>Mitigation</th></tr>
{finding_rows or '<tr><td colspan="5">No findings.</td></tr>'}</table>
</body></html>"""
