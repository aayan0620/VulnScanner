"""A deliberately weak lab of fake services, bound to 127.0.0.1 only.

It gives the scanner something realistic to find without touching any real
network. Nothing here executes commands or stores data; each service just
speaks enough of its protocol for Nmap and the active checks to recognise it.

    python lab/vulnerable_lab.py          # runs until Ctrl+C
    vulnscanner 127.0.0.1 -p 2121,2323,6379,8080,8081,8443 -o report.html

Services:
    2121  FTP that accepts anonymous login
    2323  Telnet banner (cleartext remote shell)
    6379  Redis that answers PING without a password
    8080  HTTP with no security headers and a version banner
    8081  HTTP with security headers (the "fixed" comparison)
    8443  HTTPS with a self-signed certificate (needs the openssl CLI)
"""
from __future__ import annotations

import http.server
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

HOST = "127.0.0.1"


class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class FTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 (vsFTPd 3.0.3)\r\n")
        user = None
        for raw in self.rfile:
            cmd, _, arg = raw.decode(errors="replace").strip().partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                self.wfile.write(b"331 Please specify the password.\r\n")
            elif cmd == "PASS":
                ok = user and user.lower() in ("anonymous", "ftp")
                self.wfile.write(b"230 Login successful.\r\n" if ok else b"530 Login incorrect.\r\n")
            elif cmd == "QUIT":
                self.wfile.write(b"221 Goodbye.\r\n")
                return
            elif cmd in ("SYST",):
                self.wfile.write(b"215 UNIX Type: L8\r\n")
            elif cmd in ("FEAT", "HELP"):
                self.wfile.write(b"211 End\r\n")
            else:
                self.wfile.write(b"502 Command not implemented.\r\n")


class TelnetHandler(socketserver.StreamRequestHandler):
    def handle(self):
        # IAC DO TERMINAL-TYPE, IAC WILL ECHO, then a login prompt
        self.wfile.write(b"\xff\xfd\x18\xff\xfb\x01\r\nUbuntu 22.04 LTS\r\nlab login: ")
        try:
            self.rfile.readline()
        except OSError:
            pass


class RedisHandler(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            line = self.rfile.readline()
            if not line:
                return
            text = line.decode(errors="replace").strip().upper()
            if text.startswith("*") or text.startswith("$"):
                continue  # RESP framing lines
            if text in ("PING", ""):
                self.wfile.write(b"+PONG\r\n")
            elif text == "INFO":
                body = b"# Server\r\nredis_version:6.0.16\r\nredis_mode:standalone\r\n"
                self.wfile.write(b"$%d\r\n%s\r\n" % (len(body), body))
            elif text == "QUIT":
                self.wfile.write(b"+OK\r\n")
                return
            else:
                self.wfile.write(b"-ERR unknown command\r\n")


class WeakHTTP(http.server.BaseHTTPRequestHandler):
    server_version = "Apache/2.4.41"
    sys_version = "(Ubuntu)"

    def do_GET(self):
        body = b"<html><body><h1>Lab intranet</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HardenedHTTP(WeakHTTP):
    server_version = "nginx"
    sys_version = ""

    def do_GET(self):
        body = b"<html><body><h1>Hardened</h1></body></html>"
        self.send_response(200)
        for k, v in {
            "Content-Type": "text/html",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Length": str(len(body)),
        }.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


class ThreadedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def self_signed_context(workdir: Path) -> ssl.SSLContext | None:
    if shutil.which("openssl") is None:
        return None
    key, cert = workdir / "lab.key", workdir / "lab.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=lab.local", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


def start(servers: list[socketserver.BaseServer]) -> None:
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()


def build_servers(workdir: Path) -> list[tuple[int, str, socketserver.BaseServer]]:
    servers = [
        (2121, "FTP (anonymous login)", ThreadedTCP((HOST, 2121), FTPHandler)),
        (2323, "Telnet", ThreadedTCP((HOST, 2323), TelnetHandler)),
        (6379, "Redis (no auth)", ThreadedTCP((HOST, 6379), RedisHandler)),
        (8080, "HTTP (no security headers)", ThreadedHTTP((HOST, 8080), WeakHTTP)),
        (8081, "HTTP (hardened)", ThreadedHTTP((HOST, 8081), HardenedHTTP)),
    ]
    ctx = self_signed_context(workdir)
    if ctx is not None:
        https = ThreadedHTTP((HOST, 8443), WeakHTTP)
        https.socket = ctx.wrap_socket(https.socket, server_side=True)
        servers.append((8443, "HTTPS (self-signed certificate)", https))
    return servers


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        servers = build_servers(Path(tmp))
        start([s for _, _, s in servers])
        print("Vulnerable lab running on 127.0.0.1 (Ctrl+C to stop):")
        for port, desc, _ in servers:
            print(f"  {port:<5} {desc}")
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
        for _, _, s in servers:
            s.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
