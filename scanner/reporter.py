"""Colored console summary (the file reports live in report.py)."""
from __future__ import annotations

SEVERITY_COLORS = {
    "critical": "\033[91m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[37m",
}
RESET, BOLD = "\033[0m", "\033[1m"


class Reporter:
    def __init__(self, use_color: bool = True):
        self.use_color = use_color

    def _c(self, code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if self.use_color else text

    def print_report(self, report: dict) -> None:
        line = "=" * 64
        s = report["summary"]
        print(self._c(BOLD, line))
        print(f"  VulnScanner  |  {report['nmap']['command']}")
        print(self._c(BOLD, line))
        for h in report["hosts"]:
            sev = h["severity"]
            risk = f"{h['score']}/10 {sev.upper()}"
            print(f"\n{self._c(BOLD, h['address'])}  risk {self._c(SEVERITY_COLORS[sev], risk)}")
            for sv in h["services"]:
                print(f"  {sv['port']:>5}/{sv['protocol']:<4} {sv['name'] or '?':<16} {sv['label']}")
        print(f"\n{self._c(BOLD, 'Findings')}")
        if not report["findings"]:
            print("  No findings.")
        for f in report["findings"]:
            tag = self._c(SEVERITY_COLORS[f["severity"]], f"[{f['severity'].upper()} {f['score']}]")
            where = f"{f['host']}:{f['port']}" if f["port"] else f["host"]
            print(f"  {tag} {f['title']}  ({where}, {f['rule_id']})")
            print(f"      evidence: {f['evidence']}")
            print(f"      fix:      {f['mitigation']}")
        counts = ", ".join(f"{v} {k}" for k, v in s["by_severity"].items() if v) or "none"
        print(self._c(BOLD, "\n" + line))
        print(f"  {s['hosts']} host(s), {s['open_ports']} open port(s), {s['findings']} finding(s): {counts}")
        print(f"  Overall risk score: {s['overall_risk']} / 10")
        print(self._c(BOLD, line))
