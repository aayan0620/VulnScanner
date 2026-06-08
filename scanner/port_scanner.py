import socket
import concurrent.futures
from dataclasses import dataclass, field


@dataclass
class PortResult:
    port: int
    state: str
    banner: str = ""


class PortScanner:
    def __init__(self, timeout: float = 1.0, max_workers: int = 100):
        self.timeout = timeout
        self.max_workers = max_workers

    def scan(self, host: str, ports: list[int]) -> list[PortResult]:
        resolved = self._resolve(host)
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futures = {ex.submit(self._check_port, resolved, p): p for p in ports}
            results = []
            for f in concurrent.futures.as_completed(futures):
                result = f.result()
                if result.state == "open":
                    results.append(result)
        return sorted(results, key=lambda r: r.port)

    def scan_range(self, host: str, start: int, end: int) -> list[PortResult]:
        return self.scan(host, list(range(start, end + 1)))

    def _resolve(self, host: str) -> str:
        try:
            return socket.gethostbyname(host)
        except socket.gaierror as e:
            raise ValueError(f"Cannot resolve host '{host}': {e}") from e

    def _check_port(self, ip: str, port: int) -> PortResult:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                s.connect((ip, port))
                banner = self._grab_banner(s)
                return PortResult(port=port, state="open", banner=banner)
        except (ConnectionRefusedError, socket.timeout):
            return PortResult(port=port, state="closed")
        except OSError:
            return PortResult(port=port, state="filtered")

    def _grab_banner(self, sock: socket.socket) -> str:
        try:
            sock.settimeout(0.5)
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            return sock.recv(1024).decode(errors="replace").strip()
        except Exception:
            return ""
