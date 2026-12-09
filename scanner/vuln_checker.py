"""Known-CVE matching: compare detected product versions with vulns_db."""
from __future__ import annotations

from .nmap_scanner import Host, Service
from .rules import Finding
from .vulns_db import VULN_DB

# Representative scores for each severity label in vulns_db, on the same
# 0-10 scale as the rest of the findings.
SEVERITY_SCORES = {"CRITICAL": 9.8, "HIGH": 8.1, "MEDIUM": 5.3, "LOW": 3.1, "INFO": 0.0}


class VulnChecker:
    def check_service(self, host: str, svc: Service) -> list[Finding]:
        version_str = svc.label.lower()
        findings = []
        for key in self._match_keys(svc):
            for rule in VULN_DB.get(key, []):
                if svc.version and rule.matcher(version_str):
                    findings.append(Finding(
                        rule_id=rule.cve, title=rule.description,
                        score=SEVERITY_SCORES.get(rule.severity, 5.0),
                        host=host, port=svc.port, service=svc.label,
                        evidence=f"Detected version '{svc.label}' matches {rule.cve}",
                        mitigation=f"Upgrade {key} to a release that fixes {rule.cve} and apply vendor patches.",
                        references=[f"https://nvd.nist.gov/vuln/detail/{rule.cve}"],
                    ))
        return findings

    def check(self, host: Host) -> list[Finding]:
        out: list[Finding] = []
        for svc in host.open_services:
            out.extend(self.check_service(host.address, svc))
        return out

    @staticmethod
    def _match_keys(svc: Service) -> list[str]:
        candidates = " ".join([svc.name, svc.product, svc.extrainfo]).lower()
        return [key for key in VULN_DB if key in candidates]


def merge_findings(rule_findings: list[Finding], cve_findings: list[Finding]) -> list[Finding]:
    """Drop the generic 'below baseline' finding where a specific CVE already
    explains the same port."""
    cve_ports = {(f.host, f.port) for f in cve_findings}
    kept = [f for f in rule_findings if not (f.rule_id == "NV-100" and (f.host, f.port) in cve_ports)]
    return kept + cve_findings
