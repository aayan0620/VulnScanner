"""Combine findings into per-host and overall risk scores."""
from __future__ import annotations

from dataclasses import dataclass, field

from .rules import Finding, severity_for

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass
class HostRisk:
    address: str
    score: float
    severity: str
    counts: dict[str, int] = field(default_factory=dict)


def host_risk(address: str, findings: list[Finding]) -> HostRisk:
    """Risk = the worst finding, plus 0.3 for every other medium-or-worse
    finding (each extra weakness is another way in), capped at 10.0."""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    if not findings:
        return HostRisk(address, 0.0, "info", counts)
    scores = sorted((f.score for f in findings), reverse=True)
    extra = sum(1 for s in scores[1:] if s >= 4.0)
    score = round(min(10.0, scores[0] + 0.3 * extra), 1)
    return HostRisk(address, score, severity_for(score), counts)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.score, f.host, f.port or 0, f.rule_id))
