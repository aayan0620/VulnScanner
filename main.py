#!/usr/bin/env python3
import argparse
import sys

from scanner.port_scanner import PortScanner
from scanner.nmap_scanner import NmapScanner
from scanner.vuln_checker import VulnChecker
from scanner.reporter import Reporter


DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379,
    8080, 8443, 8888, 27017,
]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="VulnScanner — scan a host for open ports and known vulnerabilities")
    p.add_argument("target", help="IP address or hostname to scan")
    p.add_argument("--ports", help="Comma-separated ports or range (e.g. 22,80,443 or 1-1024).", default=None)
    p.add_argument("--full", action="store_true", help="Scan all 65535 ports (slow).")
    p.add_argument("--no-nmap", action="store_true", help="Skip nmap service detection.")
    p.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0).")
    p.add_argument("--threads", type=int, default=100, help="Parallel threads (default: 100).")
    p.add_argument("--json", metavar="FILE", help="Export results to a JSON file.")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    return p.parse_args()


def resolve_ports(args: argparse.Namespace) -> list[int]:
    if args.full:
        return list(range(1, 65536))
    if args.ports:
        ports = []
        for part in args.ports.split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = part.split("-", 1)
                ports.extend(range(int(lo), int(hi) + 1))
            else:
                ports.append(int(part))
        return ports
    return DEFAULT_PORTS


def main() -> None:
    args = parse_args()
    reporter = Reporter(use_color=not args.no_color)
    reporter.print_banner(args.target)

    ports_to_scan = resolve_ports(args)
    print(f"Scanning {len(ports_to_scan)} port(s) on {args.target} …\n")

    ps = PortScanner(timeout=args.timeout, max_workers=args.threads)
    try:
        open_ports = ps.scan(args.target, ports_to_scan)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    reporter.print_open_ports(open_ports)

    services = []
    nm = NmapScanner()

    if args.no_nmap:
        print("nmap scan skipped (--no-nmap).\n")
    elif not nm.available:
        print("nmap not found — skipping service detection.\n")
    else:
        open_port_str = ",".join(str(r.port) for r in open_ports)
        if open_port_str:
            print(f"Running nmap service detection on open ports: {open_port_str} …\n")
            try:
                services = nm.scan(args.target, ports=open_port_str)
            except Exception as e:
                print(f"nmap error: {e}\n", file=sys.stderr)
        else:
            print("No open ports to pass to nmap.\n")

    reporter.print_services(services)

    findings = []
    if services:
        vc = VulnChecker()
        findings = vc.check(services)
        reporter.print_findings(findings)
    else:
        print("Skipping vuln check — no service version data available.\n")

    reporter.print_summary(len(open_ports), len(services), len(findings))

    if args.json:
        reporter.export_json(args.target, open_ports, services, findings, args.json)


if __name__ == "__main__":
    main()
