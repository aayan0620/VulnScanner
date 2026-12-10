"""Scope enforcement: decide which targets the scanner is allowed to touch.

By default only loopback addresses are in scope. Anything else must be listed
in a scope file that the operator writes to record what they are authorized
to test (one IP, CIDR range or hostname per line, '#' for comments).
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path


class ScopeError(ValueError):
    """Raised when a target is outside the authorized scope."""


@dataclass
class Scope:
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    hostnames: set[str] = field(default_factory=set)

    @classmethod
    def from_file(cls, path: str | Path | None) -> "Scope":
        scope = cls()
        if path is None:
            return scope
        for raw in Path(path).read_text().splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            try:
                scope.networks.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                scope.hostnames.add(line.lower())
        return scope

    def resolve(self, target: str) -> list[str]:
        """Expand a target (IP, CIDR or hostname) to IPs, enforcing scope.

        Returns the list of IP strings to scan. Raises ScopeError if any
        resolved address is outside scope.
        """
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            net = None

        if net is not None:
            if net.num_addresses > 1024:
                raise ScopeError(f"{target}: refusing to scan more than 1024 addresses at once")
            addrs = [net.network_address] if net.num_addresses == 1 else list(net.hosts())
            for addr in addrs:
                self._check_ip(addr, target)
            return [str(a) for a in addrs]

        # Hostname: resolve, then require that either the name itself is in
        # the scope file or every address it resolves to is.
        try:
            infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise ScopeError(f"{target}: cannot resolve ({exc})") from exc
        addrs = sorted({ipaddress.ip_address(i[4][0]) for i in infos}, key=str)
        if target.lower() not in self.hostnames:
            for addr in addrs:
                self._check_ip(addr, target)
        return [str(a) for a in addrs if a.version == 4] or [str(a) for a in addrs]

    def allows_ip(self, addr: ipaddress._BaseAddress) -> bool:
        if addr.is_loopback:
            return True
        return any(addr in n for n in self.networks if n.version == addr.version)

    def _check_ip(self, addr: ipaddress._BaseAddress, target: str) -> None:
        if not self.allows_ip(addr):
            raise ScopeError(
                f"{target} ({addr}) is not in scope. Only loopback is allowed by default; "
                "add hosts you are authorized to test to a scope file and pass --scope."
            )
