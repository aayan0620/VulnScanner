from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional
import shutil


@dataclass
class ServiceInfo:
    port: int
    protocol: str
    state: str
    service: str
    product: str = ""
    version: str = ""
    extra_info: str = ""
    cpe: list[str] = field(default_factory=list)

    @property
    def version_string(self) -> str:
        parts = filter(None, [self.product, self.version, self.extra_info])
        return " ".join(parts)


class NmapScanner:
    def __init__(self):
        self._available = self._check_availability()

    @property
    def available(self) -> bool:
        return self._available

    def scan(self, host: str, ports: Optional[str] = None, arguments: str = "-sV --version-intensity 5") -> list[ServiceInfo]:
        if not self._available:
            raise RuntimeError("nmap is not installed or python-nmap is missing.")

        import nmap

        nm = nmap.PortScanner()
        port_arg = ports if ports else "1-65535"
        nm.scan(hosts=host, ports=port_arg, arguments=arguments)

        results: list[ServiceInfo] = []
        for host_addr in nm.all_hosts():
            for proto in nm[host_addr].all_protocols():
                for port, data in nm[host_addr][proto].items():
                    if data["state"] != "open":
                        continue
                    results.append(
                        ServiceInfo(
                            port=port,
                            protocol=proto,
                            state=data["state"],
                            service=data.get("name", ""),
                            product=data.get("product", ""),
                            version=data.get("version", ""),
                            extra_info=data.get("extrainfo", ""),
                            cpe=data.get("cpe", "").split() if data.get("cpe") else [],
                        )
                    )
        return sorted(results, key=lambda s: s.port)

    @staticmethod
    def _check_availability() -> bool:
        if shutil.which("nmap") is None:
            return False
        try:
            import nmap
            return True
        except ImportError:
            return False
