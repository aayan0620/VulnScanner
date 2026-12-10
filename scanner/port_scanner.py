"""Fallback TCP connect scanner for machines without Nmap.

It finds open ports but cannot identify services, so only port-based rules
apply. Install Nmap for version detection and CVE matching.
"""
from __future__ import annotations

import concurrent.futures
import socket
import time

from .nmap_scanner import Host, ScanResult, Service


class PortScanner:
    def __init__(self, timeout: float = 1.0, max_workers: int = 100):
        self.timeout = timeout
        self.max_workers = max_workers

    def scan(self, ips: list[str], ports: list[int]) -> ScanResult:
        t0 = time.time()
        hosts = []
        for ip in ips:
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
                open_ports = [p for p, ok in zip(ports, ex.map(lambda p: self._is_open(ip, p), ports)) if ok]
            hosts.append(Host(address=ip, state="up",
                              services=[Service(port=p, protocol="tcp", state="open") for p in open_ports]))
        return ScanResult(hosts=hosts, command=f"socket connect scan ({len(ports)} ports)", nmap_version="n/a",
                          ports_scanned=len(ports), started=time.strftime("%c"), elapsed=round(time.time() - t0, 2))

    def _is_open(self, ip: str, port: int) -> bool:
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                return True
        except OSError:
            return False


# Ports used by the fallback scanner: the services the rules know about.
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 443, 445, 465, 587, 993, 995,
                 1433, 1521, 2121, 2323, 3306, 3389, 5432, 5900, 5901, 6379, 8000, 8008, 8080, 8081,
                 8443, 8888, 9200, 27017]
