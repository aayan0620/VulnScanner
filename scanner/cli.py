"""Command-line interface: vulnscanner <targets> [options]"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from . import __version__
from .checks import run_active_checks
from .nmap_scanner import NmapNotFound, parse_nmap_xml, run_nmap
from .port_scanner import DEFAULT_PORTS, PortScanner
from .report import build_report, to_html, to_json, to_markdown
from .reporter import Reporter
from .rules import evaluate_host
from .scope import Scope, ScopeError
from .scoring import host_risk, sort_findings
from .vuln_checker import VulnChecker, merge_findings

FORMATS = {"json": to_json, "md": to_markdown, "html": to_html}


def parse_ports(spec: str) -> list[int]:
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        elif part:
            ports.append(int(part))
    return ports


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="vulnscanner",
        description="Scan hosts with Nmap, match known CVEs and misconfigurations, score risk and write "
                    "reports with mitigations. Only scan systems you own or are authorized to test.")
    p.add_argument("targets", nargs="*", default=["127.0.0.1"], help="IPs, CIDR ranges or hostnames (default 127.0.0.1)")
    p.add_argument("--scope", help="file listing authorized targets beyond loopback")
    p.add_argument("--top-ports", type=int, default=100, help="scan Nmap's N most common TCP ports (default 100)")
    p.add_argument("-p", "--ports", help="explicit ports, e.g. 22,80,8000-8100 (overrides --top-ports)")
    p.add_argument("--full", action="store_true", help="scan all 65535 ports (slow)")
    p.add_argument("--no-nmap", action="store_true", help="use the built-in socket scanner (no service detection)")
    p.add_argument("--no-active", action="store_true", help="skip active follow-up checks")
    p.add_argument("--from-xml", help="analyze an existing Nmap XML file instead of scanning")
    p.add_argument("-o", "--output", action="append", default=[], help="write a report (.json, .md, .html); repeatable")
    p.add_argument("--json", metavar="FILE", help="same as -o FILE.json (kept for compatibility)")
    p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                   help="exit with status 2 if any finding is at or above this severity")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.json:
        args.output.append(args.json)
    for out in args.output:
        if Path(out).suffix.lstrip(".").lower() not in FORMATS:
            print(f"error: unknown report format for {out} (use .json, .md or .html)", file=sys.stderr)
            return 1

    if args.from_xml:
        scan = parse_nmap_xml(Path(args.from_xml).read_text())
        run_active = False
    else:
        try:
            scope = Scope.from_file(args.scope)
            ips = [ip for t in args.targets for ip in scope.resolve(t)]
        except ScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        ports = "1-65535" if args.full else args.ports
        use_nmap = not args.no_nmap and shutil.which("nmap") is not None
        if not args.no_nmap and not use_nmap:
            print("[!] nmap not found; falling back to the socket scanner (no service detection)", file=sys.stderr)
        print(f"[*] Scanning {len(ips)} host(s) ...", file=sys.stderr)
        try:
            if use_nmap:
                scan = run_nmap(ips, top_ports=args.top_ports, ports=ports)
            else:
                scan = PortScanner().scan(ips, parse_ports(ports) if ports else DEFAULT_PORTS)
        except NmapNotFound as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        run_active = not args.no_active

    checker = VulnChecker()
    findings, risks = [], []
    for host in scan.hosts:
        host_findings = merge_findings(evaluate_host(host), checker.check(host))
        if run_active:
            host_findings += run_active_checks(host)
        findings += host_findings
        risks.append(host_risk(host.address, host_findings))
    report = build_report(scan, sort_findings(findings), risks)

    Reporter(use_color=not args.no_color and sys.stdout.isatty()).print_report(report)
    for out in args.output:
        Path(out).write_text(FORMATS[Path(out).suffix.lstrip(".").lower()](report))
        print(f"[+] Wrote {out}", file=sys.stderr)

    if args.fail_on:
        order = ["low", "medium", "high", "critical"]
        if any(f["severity"] in order and order.index(f["severity"]) >= order.index(args.fail_on)
               for f in report["findings"]):
            return 2
    return 0
