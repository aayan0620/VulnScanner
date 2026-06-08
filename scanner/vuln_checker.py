from __future__ import annotations
from dataclasses import dataclass
from .vulns_db import VULN_DB
from .nmap_scanner import ServiceInfo


@dataclass
class Finding:
    port: int
    service: str
    version_string: str
    cve: str
    description: str
    severity: str


class VulnChecker:
    SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    def check(self, services: list[ServiceInfo]) -> list[Finding]:
        findings: list[Finding] = []
        for svc in services:
            findings.extend(self._check_service(svc))
        return sorted(findings, key=lambda f: self.SEVERITY_ORDER.get(f.severity, 99))

    def _check_service(self, svc: ServiceInfo) -> list[Finding]:
        version_str = svc.version_string.lower()
        matched_keys = self._match_keys(svc)

        findings = []
        for key in matched_keys:
            for rule in VULN_DB.get(key, []):
                if rule.matcher(version_str):
                    findings.append(
                        Finding(
                            port=svc.port,
                            service=svc.service,
                            version_string=svc.version_string,
                            cve=rule.cve,
                            description=rule.description,
                            severity=rule.severity,
                        )
                    )
        return findings

    def _match_keys(self, svc: ServiceInfo) -> list[str]:
        candidates = " ".join([svc.service, svc.product, svc.extra_info]).lower()
        return [key for key in VULN_DB if key in candidates]
