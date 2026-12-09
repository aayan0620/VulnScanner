"""Passive rules: turn what Nmap saw into findings with risk scores.

Scores use a 0.0-10.0 scale with the same severity bands as CVSS v3
(0.1-3.9 low, 4.0-6.9 medium, 7.0-8.9 high, 9.0-10.0 critical). They are
the scanner's own estimates for "this service is reachable", not CVSS scores
for a specific CVE.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .nmap_scanner import Host, Service


def severity_for(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


@dataclass
class Finding:
    rule_id: str
    title: str
    score: float
    host: str
    port: int | None
    service: str
    evidence: str
    mitigation: str
    references: list[str] = field(default_factory=list)
    source: str = "passive"  # passive (from Nmap data) or active (follow-up check)

    @property
    def severity(self) -> str:
        return severity_for(self.score)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity
        return d


@dataclass(frozen=True)
class ExposureRule:
    rule_id: str
    names: tuple[str, ...]          # Nmap service names that match
    ports: tuple[int, ...]          # ports that match when the name is unknown
    title: str
    score: float
    mitigation: str
    references: tuple[str, ...] = ()


EXPOSURE_RULES: tuple[ExposureRule, ...] = (
    ExposureRule("NV-001", ("telnet",), (23, 2323), "Telnet exposes a cleartext remote shell", 8.8,
                 "Disable Telnet and use SSH with key-based authentication.",
                 ("https://attack.mitre.org/techniques/T1040/",)),
    ExposureRule("NV-002", ("ftp",), (21,), "FTP transmits credentials in cleartext", 5.9,
                 "Replace FTP with SFTP or FTPS; if FTP must stay, restrict it to a management network.",
                 ("https://attack.mitre.org/techniques/T1040/",)),
    ExposureRule("NV-003", ("microsoft-ds", "netbios-ssn", "smb"), (139, 445),
                 "SMB/NetBIOS file sharing is reachable", 8.1,
                 "Block TCP 139/445 at the perimeter, disable SMBv1 and require SMB signing.",
                 ("https://attack.mitre.org/techniques/T1021/002/",)),
    ExposureRule("NV-004", ("ms-wbt-server", "rdp"), (3389,), "Remote Desktop (RDP) is reachable", 7.5,
                 "Put RDP behind a VPN or gateway, enable Network Level Authentication and lockout policies.",
                 ("https://attack.mitre.org/techniques/T1021/001/",)),
    ExposureRule("NV-005", ("vnc",), (5900, 5901), "VNC remote desktop is reachable", 7.5,
                 "Tunnel VNC over SSH or a VPN and require strong authentication.",
                 ("https://attack.mitre.org/techniques/T1021/005/",)),
    ExposureRule("NV-006", ("redis",), (6379,), "Redis is reachable over the network", 7.3,
                 "Bind Redis to localhost or a private interface, enable protected-mode and requirepass/ACLs.",
                 ("https://redis.io/docs/latest/operate/oss_and_stack/management/security/",)),
    ExposureRule("NV-007", ("mongodb", "mongod"), (27017,), "MongoDB is reachable over the network", 7.3,
                 "Bind MongoDB to a private interface and enable authentication (security.authorization).",
                 ()),
    ExposureRule("NV-008", ("mysql", "postgresql", "ms-sql-s", "oracle-tns"), (3306, 5432, 1433, 1521),
                 "Database server is reachable over the network", 6.5,
                 "Restrict database ports to application hosts with a firewall; never expose them publicly.",
                 ()),
    ExposureRule("NV-009", ("elasticsearch", "wap-wsp"), (9200,), "Elasticsearch HTTP API is reachable", 7.3,
                 "Enable Elasticsearch security (TLS + authentication) and restrict port 9200.",
                 ()),
    ExposureRule("NV-010", ("snmp",), (161,), "SNMP is reachable", 5.3,
                 "Use SNMPv3 with authPriv, change default community strings, restrict by ACL.",
                 ()),
    ExposureRule("NV-011", ("http", "http-proxy", "http-alt"), (80, 8000, 8008, 8080, 8888),
                 "Web service is served over unencrypted HTTP", 4.3,
                 "Serve the site over HTTPS and redirect HTTP to HTTPS with HSTS.",
                 ("https://owasp.org/www-project-secure-headers/",)),
    ExposureRule("NV-012", ("rpcbind", "msrpc"), (111, 135), "RPC endpoint mapper is reachable", 5.0,
                 "Block RPC ports at the perimeter; they leak service information and widen attack surface.",
                 ()),
)


# Minimum versions this tool treats as a reasonable baseline. A service below
# the baseline is flagged for review; this is not a CVE match.
VERSION_BASELINES: dict[str, tuple[tuple[int, ...], str]] = {
    "OpenSSH": ((9, 6), "OpenSSH below 9.6 is affected by the Terrapin prefix-truncation attack (CVE-2023-48795)."),
    "Apache httpd": ((2, 4, 62), "Apache httpd releases before 2.4.62 have published security fixes."),
    "nginx": ((1, 26), "nginx releases before the 1.26 stable branch are out of support."),
    "vsftpd": ((3, 0, 5), "vsftpd releases before 3.0.5 are outdated."),
    "ProFTPD": ((1, 3, 8), "ProFTPD releases before 1.3.8 have published security fixes."),
    "Redis": ((7, 2), "Redis releases before 7.2 are out of support."),
}


def _parse_version(text: str) -> tuple[int, ...] | None:
    m = re.match(r"(\d+(?:\.\d+)*)", text.replace("p", ".").strip())
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split(".") if x != "")


def _rule_matches(rule: ExposureRule, svc: Service) -> bool:
    if svc.name in rule.names:
        # An "http" service wrapped in TLS is HTTPS, so the cleartext rule does not apply.
        return not (rule.rule_id == "NV-011" and svc.tunnel == "ssl")
    # Fall back to the port number only when Nmap could not name the service.
    return svc.name in ("", "unknown") and svc.port in rule.ports


def evaluate_host(host: Host) -> list[Finding]:
    findings: list[Finding] = []
    for svc in host.open_services:
        for rule in EXPOSURE_RULES:
            if _rule_matches(rule, svc):
                findings.append(Finding(
                    rule_id=rule.rule_id, title=rule.title, score=rule.score,
                    host=host.address, port=svc.port, service=svc.label,
                    evidence=f"{svc.protocol}/{svc.port} open, Nmap identified '{svc.name or 'unknown'}'",
                    mitigation=rule.mitigation, references=list(rule.references),
                ))
                break

        for product, (minimum, note) in VERSION_BASELINES.items():
            if svc.product.lower().startswith(product.lower()) and svc.version:
                found = _parse_version(svc.version)
                if found is not None and found < minimum:
                    findings.append(Finding(
                        rule_id="NV-100", title=f"{product} {svc.version} is below the recommended baseline",
                        score=5.3, host=host.address, port=svc.port, service=svc.label,
                        evidence=f"Version banner '{svc.version}' < {'.'.join(map(str, minimum))}. {note}",
                        mitigation=f"Upgrade {product} to {'.'.join(map(str, minimum))} or later and subscribe to vendor advisories.",
                    ))

    if len(host.open_services) >= 15:
        findings.append(Finding(
            rule_id="NV-200", title="Large attack surface: many open ports", score=4.0,
            host=host.address, port=None, service="-",
            evidence=f"{len(host.open_services)} open TCP ports in the scanned range",
            mitigation="Disable services that are not needed and apply a default-deny host firewall.",
        ))
    return findings
