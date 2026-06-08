from __future__ import annotations
import json
from datetime import datetime
from .nmap_scanner import ServiceInfo
from .port_scanner import PortResult
from .vuln_checker import Finding


SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH":     "\033[31m",
    "MEDIUM":   "\033[33m",
    "LOW":      "\033[36m",
    "INFO":     "\033[37m",
}
RESET = "\033[0m"
BOLD  = "\033[1m"


class Reporter:
    def __init__(self, use_color: bool = True, output_format: str = "text"):
        self.use_color = use_color
        self.output_format = output_format

    def print_banner(self, target: str) -> None:
        print(f"\n{BOLD}{'='*60}{RESET}" if self.use_color else "=" * 60)
        print(f"  VulnScanner — target: {target}")
        print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{BOLD}{'='*60}{RESET}\n" if self.use_color else "=" * 60 + "\n")

    def print_open_ports(self, results: list[PortResult]) -> None:
        if not results:
            print("  No open ports found (socket scan).\n")
            return
        print(f"{BOLD}Open Ports (socket scan):{RESET}" if self.use_color else "Open Ports (socket scan):")
        for r in results:
            banner_snippet = f"  {r.banner[:60]}..." if len(r.banner) > 60 else f"  {r.banner}"
            print(f"  {r.port:>5}/tcp  open")
            if r.banner:
                print(f"         {banner_snippet.strip()}")
        print()

    def print_services(self, services: list[ServiceInfo]) -> None:
        if not services:
            print("  No services detected (nmap scan).\n")
            return
        print(f"{BOLD}Services (nmap scan):{RESET}" if self.use_color else "Services (nmap scan):")
        for s in services:
            ver = s.version_string or "unknown version"
            print(f"  {s.port:>5}/{s.protocol:<4}  {s.state:<8}  {s.service:<15}  {ver}")
        print()

    def print_findings(self, findings: list[Finding]) -> None:
        if not findings:
            self._ok("No known vulnerabilities matched.\n")
            return
        print(f"{BOLD}Vulnerability Findings:{RESET}" if self.use_color else "Vulnerability Findings:")
        for f in findings:
            color = SEVERITY_COLORS.get(f.severity, "")
            reset = RESET if self.use_color else ""
            sev_tag = f"{color}[{f.severity}]{reset}" if self.use_color else f"[{f.severity}]"
            print(f"  {sev_tag} Port {f.port} — {f.cve}")
            print(f"         Service : {f.service}  ({f.version_string})")
            print(f"         Detail  : {f.description}")
            print()

    def print_summary(self, open_count: int, service_count: int, finding_count: int) -> None:
        print(f"{BOLD}{'='*60}{RESET}" if self.use_color else "=" * 60)
        print(f"  Summary: {open_count} open port(s), {service_count} service(s) identified, "
              f"{finding_count} finding(s)")
        print(f"{BOLD}{'='*60}{RESET}\n" if self.use_color else "=" * 60 + "\n")

    def export_json(self, target: str, open_ports: list[PortResult], services: list[ServiceInfo], findings: list[Finding], path: str) -> None:
        data = {
            "target": target,
            "scanned_at": datetime.now().isoformat(),
            "open_ports": [{"port": r.port, "banner": r.banner} for r in open_ports],
            "services": [{"port": s.port, "protocol": s.protocol, "service": s.service, "version": s.version_string} for s in services],
            "findings": [{"port": f.port, "service": f.service, "version": f.version_string, "cve": f.cve, "severity": f.severity, "description": f.description} for f in findings],
        }
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2)
        print(f"Results exported to {path}")

    def _ok(self, msg: str) -> None:
        color = "\033[92m" if self.use_color else ""
        reset = RESET if self.use_color else ""
        print(f"  {color}✔{reset} {msg}")
