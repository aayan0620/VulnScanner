from dataclasses import dataclass, field

from dataclasses import dataclass, field
from typing import Callable


@dataclass
class VulnRule:
    cve: str
    description: str
    severity: str
    matcher: Callable[[str], bool] = field(repr=False)


def _ver_below(version_str: str, major: int, minor: int, patch: int = 0) -> bool:
    import re
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", version_str)
    if not m:
        return False
    v = tuple(int(x or 0) for x in m.groups())
    return v < (major, minor, patch)


VULN_DB: dict[str, list[VulnRule]] = {
    "openssh": [
        VulnRule(cve="CVE-2023-38408", description="OpenSSH < 9.3p2: remote code execution via ssh-agent", severity="CRITICAL", matcher=lambda v: _ver_below(v, 9, 3)),
        VulnRule(cve="CVE-2016-0777", description="OpenSSH < 7.1p2: information leak via roaming", severity="HIGH", matcher=lambda v: _ver_below(v, 7, 1)),
    ],
    "apache": [
        VulnRule(cve="CVE-2021-41773", description="Apache HTTP 2.4.49: path traversal / RCE", severity="CRITICAL", matcher=lambda v: "2.4.49" in v),
        VulnRule(cve="CVE-2022-22720", description="Apache HTTP < 2.4.53: HTTP request smuggling", severity="HIGH", matcher=lambda v: _ver_below(v, 2, 4, 53)),
    ],
    "nginx": [
        VulnRule(cve="CVE-2021-23017", description="nginx < 1.21.0: DNS resolver buffer overflow", severity="HIGH", matcher=lambda v: _ver_below(v, 1, 21, 0)),
    ],
    "vsftpd": [
        VulnRule(cve="CVE-2011-2523", description="vsftpd 2.3.4: backdoor command execution", severity="CRITICAL", matcher=lambda v: "2.3.4" in v),
    ],
    "proftpd": [
        VulnRule(cve="CVE-2019-12815", description="ProFTPD < 1.3.6: arbitrary file copy via mod_copy", severity="CRITICAL", matcher=lambda v: _ver_below(v, 1, 3, 6)),
    ],
    "mysql": [
        VulnRule(cve="CVE-2012-2122", description="MySQL < 5.6.6: authentication bypass", severity="CRITICAL", matcher=lambda v: _ver_below(v, 5, 6, 6)),
    ],
    "postgresql": [
        VulnRule(cve="CVE-2019-10164", description="PostgreSQL < 11.3: stack-based buffer overflow", severity="HIGH", matcher=lambda v: _ver_below(v, 11, 3)),
    ],
    "samba": [
        VulnRule(cve="CVE-2017-7494", description="Samba < 4.6.4: remote code execution (SambaCry)", severity="CRITICAL", matcher=lambda v: _ver_below(v, 4, 6, 4)),
    ],
    "iis": [
        VulnRule(cve="CVE-2017-7269", description="IIS 6.0: WebDAV buffer overflow", severity="CRITICAL", matcher=lambda v: "6.0" in v),
    ],
    "exim": [
        VulnRule(cve="CVE-2019-10149", description="Exim < 4.92: remote code execution", severity="CRITICAL", matcher=lambda v: _ver_below(v, 4, 92)),
    ],
    "php": [
        VulnRule(cve="CVE-2019-11043", description="PHP < 7.3.11 with nginx: remote code execution via FPM", severity="CRITICAL", matcher=lambda v: _ver_below(v, 7, 3, 11)),
    ],
}
