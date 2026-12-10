"""Active follow-up checks.

These connect to services Nmap found and look for specific misconfigurations.
They are read-only: they never write data, brute-force passwords or send
exploit payloads. They run only against targets that passed the scope check.
"""
from __future__ import annotations

import ftplib
import http.client
import socket
import ssl

from .rules import Finding
from .nmap_scanner import Host, Service

TIMEOUT = 4.0

SECURITY_HEADERS = {
    "strict-transport-security": "Enforces HTTPS on future visits (HSTS).",
    "content-security-policy": "Restricts where scripts and other resources may load from.",
    "x-frame-options": "Prevents clickjacking by controlling framing.",
    "x-content-type-options": "Stops MIME-type sniffing (should be 'nosniff').",
    "referrer-policy": "Limits how much URL information is leaked in the Referer header.",
}


def _is_http(svc: Service) -> bool:
    return svc.name.startswith("http") or svc.name in ("https", "ssl/http")


def check_http_headers(host: str, svc: Service) -> list[Finding]:
    tls = svc.tunnel == "ssl" or svc.name == "https"
    conn_cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
    kwargs = {"timeout": TIMEOUT}
    if tls:
        kwargs["context"] = ssl._create_unverified_context()  # we inspect, not trust
    conn = conn_cls(host, svc.port, **kwargs)
    try:
        conn.request("GET", "/", headers={"User-Agent": "VulnScanner/2.0"})
        resp = conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
    except (OSError, http.client.HTTPException):
        return []
    finally:
        conn.close()

    findings: list[Finding] = []
    wanted = dict(SECURITY_HEADERS)
    if not tls:
        wanted.pop("strict-transport-security")  # HSTS only applies over HTTPS
    missing = [h for h in wanted if h not in headers]
    if missing:
        findings.append(Finding(
            rule_id="NV-301", title="HTTP security headers missing", score=min(3.0 + 0.5 * len(missing), 5.3),
            host=host, port=svc.port, service=svc.label,
            evidence="Missing: " + ", ".join(missing), source="active",
            mitigation="Add the missing headers in the web server or app config: "
                       + " ".join(f"{h}: {wanted[h]}" for h in missing),
            references=["https://owasp.org/www-project-secure-headers/"],
        ))
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if any(ch.isdigit() for ch in server + powered):
        findings.append(Finding(
            rule_id="NV-302", title="Web server discloses software version", score=2.6,
            host=host, port=svc.port, service=svc.label, source="active",
            evidence=f"Server: '{server}'" + (f", X-Powered-By: '{powered}'" if powered else ""),
            mitigation="Hide version banners (e.g. 'ServerTokens Prod' in Apache, 'server_tokens off' in nginx).",
        ))
    return findings


def check_ftp_anonymous(host: str, svc: Service) -> list[Finding]:
    ftp = ftplib.FTP()
    try:
        ftp.connect(host, svc.port, timeout=TIMEOUT)
        ftp.login("anonymous", "vulnscanner@example.invalid")
    except (OSError, ftplib.Error, EOFError):
        return []
    finally:
        try:
            ftp.close()
        except OSError:
            pass
    return [Finding(
        rule_id="NV-303", title="FTP allows anonymous login", score=7.5,
        host=host, port=svc.port, service=svc.label, source="active",
        evidence="Login as 'anonymous' was accepted",
        mitigation="Disable anonymous FTP (e.g. 'anonymous_enable=NO' in vsftpd) unless it is a deliberate public mirror.",
        references=["https://attack.mitre.org/techniques/T1078/001/"],
    )]


def check_redis_noauth(host: str, svc: Service) -> list[Finding]:
    try:
        with socket.create_connection((host, svc.port), timeout=TIMEOUT) as sock:
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            reply = sock.recv(64)
    except OSError:
        return []
    if reply.startswith(b"+PONG"):
        return [Finding(
            rule_id="NV-304", title="Redis accepts commands without authentication", score=9.8,
            host=host, port=svc.port, service=svc.label, source="active",
            evidence="Unauthenticated PING returned +PONG",
            mitigation="Set 'requirepass' or ACL users, enable protected-mode and bind to a private interface.",
            references=["https://redis.io/docs/latest/operate/oss_and_stack/management/security/"],
        )]
    return []


def check_tls_certificate(host: str, svc: Service) -> list[Finding]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, svc.port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                proto = tls.version()
    except (OSError, ssl.SSLError):
        return []

    findings: list[Finding] = []
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(Finding(
            rule_id="NV-305", title=f"Deprecated protocol negotiated ({proto})", score=5.9,
            host=host, port=svc.port, service=svc.label, source="active",
            evidence=f"Server negotiated {proto}", mitigation="Allow only TLS 1.2 and TLS 1.3.",
        ))

    # Verify the chain separately so we can say *why* it failed.
    verify_ctx = ssl.create_default_context()
    verify_ctx.check_hostname = False
    try:
        with socket.create_connection((host, svc.port), timeout=TIMEOUT) as raw:
            with verify_ctx.wrap_socket(raw, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as exc:
        reason = exc.verify_message or str(exc)
        score = 6.5 if "expired" in reason else 5.3
        findings.append(Finding(
            rule_id="NV-306", title="TLS certificate is not trusted", score=score,
            host=host, port=svc.port, service=svc.label, source="active",
            evidence=f"Certificate verification failed: {reason}",
            mitigation="Install a certificate from a trusted CA (e.g. Let's Encrypt) and renew it before expiry.",
        ))
    except (OSError, ssl.SSLError):
        pass
    return findings


def run_active_checks(host: Host) -> list[Finding]:
    findings: list[Finding] = []
    for svc in host.open_services:
        if _is_http(svc):
            findings += check_http_headers(host.address, svc)
        if svc.name == "ftp":
            findings += check_ftp_anonymous(host.address, svc)
        if svc.name == "redis":
            findings += check_redis_noauth(host.address, svc)
        if svc.tunnel == "ssl" or svc.name in ("https", "imaps", "pop3s", "smtps", "ldaps"):
            findings += check_tls_certificate(host.address, svc)
    return findings
