"""Run Nmap and parse its XML output into simple data objects."""
from __future__ import annotations

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field


@dataclass
class Service:
    port: int
    protocol: str
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""  # "ssl" when Nmap detected TLS wrapping

    @property
    def label(self) -> str:
        parts = [self.product, self.version, self.extrainfo and f"({self.extrainfo})"]
        return " ".join(p for p in parts if p) or self.name or "unknown"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["label"] = self.label
        return d


@dataclass
class Host:
    address: str
    hostname: str = ""
    state: str = "unknown"
    services: list[Service] = field(default_factory=list)

    @property
    def open_services(self) -> list[Service]:
        return [s for s in self.services if s.state == "open"]


@dataclass
class ScanResult:
    hosts: list[Host]
    command: str
    nmap_version: str
    ports_scanned: int
    started: str
    elapsed: float


class NmapNotFound(RuntimeError):
    pass


def build_command(targets: list[str], top_ports: int | None = 100, ports: str | None = None,
                  version_intensity: int = 5, timing: int = 4) -> list[str]:
    """Build an unprivileged Nmap TCP connect + service detection command."""
    cmd = ["nmap", "-sT", "-sV", f"--version-intensity={version_intensity}", "-Pn",
           f"-T{timing}", "--open", "-oX", "-"]
    if ports:
        cmd += ["-p", ports]
    else:
        cmd += ["--top-ports", str(top_ports or 100)]
    return cmd + targets


def run_nmap(targets: list[str], **kwargs) -> ScanResult:
    if shutil.which("nmap") is None:
        raise NmapNotFound("nmap is not installed or not on PATH (https://nmap.org/download)")
    cmd = build_command(targets, **kwargs)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap exited with {proc.returncode}: {proc.stderr.strip()}")
    return parse_nmap_xml(proc.stdout)


def _count_ports(services_attr: str) -> int:
    total = 0
    for chunk in services_attr.split(","):
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            total += int(hi) - int(lo) + 1
        elif chunk:
            total += 1
    return total


_HTTP_REPLY = re.compile(r"r\((?:GetRequest|FourOhFourRequest|HTTPOptions),\d+,\"HTTP/1\\\.[01]")


def _apply_fingerprint_fallback(service: Service, svc_el: ET.Element | None) -> None:
    """When Nmap could not match a signature it only guesses the name from its
    port table (method="table") and stores the raw replies in servicefp. If
    those replies are HTTP, call the service http so the web checks still run."""
    if svc_el is None or svc_el.get("method") != "table":
        return
    if _HTTP_REPLY.search(svc_el.get("servicefp", "")):
        service.name = "http"
        service.extrainfo = "identified from raw HTTP response"


def parse_nmap_xml(xml_text: str) -> ScanResult:
    root = ET.fromstring(xml_text)
    scaninfo = root.find("scaninfo")
    ports_scanned = _count_ports(scaninfo.get("services", "")) if scaninfo is not None else 0
    finished = root.find("runstats/finished")
    elapsed = float(finished.get("elapsed", 0)) if finished is not None else 0.0

    hosts: list[Host] = []
    for h in root.findall("host"):
        # Element truthiness depends on child count, so compare with None explicitly.
        addr_el = h.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = h.find("address")
        host = Host(address=addr_el.get("addr") if addr_el is not None else "?")
        name_el = h.find("hostnames/hostname")
        if name_el is not None:
            host.hostname = name_el.get("name", "")
        status = h.find("status")
        if status is not None:
            host.state = status.get("state", "unknown")
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            host.services.append(Service(
                port=int(p.get("portid")),
                protocol=p.get("protocol", "tcp"),
                state=state.get("state", "") if state is not None else "",
                name=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
                extrainfo=svc.get("extrainfo", "") if svc is not None else "",
                tunnel=svc.get("tunnel", "") if svc is not None else "",
            ))
            _apply_fingerprint_fallback(host.services[-1], svc)
        hosts.append(host)

    return ScanResult(
        hosts=hosts,
        command=root.get("args", ""),
        nmap_version=root.get("version", ""),
        ports_scanned=ports_scanned,
        started=root.get("startstr", ""),
        elapsed=elapsed,
    )
