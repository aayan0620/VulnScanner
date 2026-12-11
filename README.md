# Network Vulnerability Scanner

VulnScanner is a Python CLI tool that scans hosts with [Nmap](https://nmap.org), fingerprints the services behind each open port, and flags known CVEs and common misconfigurations. Every finding and host gets a 0–10 risk score, and the results are written as JSON, Markdown and HTML reports with a recommended fix for each issue.

I built this to go a step further than a basic port scanner. Instead of just showing what's open, it identifies what software and version is running, checks it against known vulnerabilities, probes for misconfigurations, and turns all of that into a prioritized report.

> **Only scan systems you own or have written permission to test.** By default the scanner refuses any target that is not a loopback address; see [Scope](#scope-and-safety).

![CI](https://github.com/aayan0620/network-vuln-scanner/actions/workflows/ci.yml/badge.svg)

## What it does

1. **Discovery.** Runs an unprivileged Nmap TCP connect scan with service/version detection (`nmap -sT -sV`) over the 100 most common ports by default, or any port list you give it.
2. **Known CVEs.** Matches detected product versions against a CVE table (OpenSSH, Apache, nginx, vsftpd, ProFTPD, MySQL, PostgreSQL, Samba, IIS, Exim, PHP) in `scanner/vulns_db.py`.
3. **Exposure rules.** Matches each open service against 12 exposure rules (Telnet, FTP, SMB, RDP, VNC, Redis, MongoDB, SQL databases, Elasticsearch, SNMP, RPC, cleartext HTTP) and flags versions below a maintained baseline when no specific CVE already covers them.
4. **Active checks.** Read-only follow-ups against in-scope hosts:
   - missing HTTP security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, HSTS on HTTPS)
   - version disclosure in `Server` / `X-Powered-By`
   - anonymous FTP login
   - Redis answering commands without authentication
   - untrusted, self-signed or expired TLS certificates and deprecated TLS versions
5. **Risk scoring.** Each finding gets a score on the CVSS v3 severity scale (low < 4.0 ≤ medium < 7.0 ≤ high < 9.0 ≤ critical). A host's risk is its worst finding plus 0.3 for every other medium-or-worse finding, capped at 10. These are the tool's own estimates for a reachable service, not CVSS scores for a specific CVE.
6. **Reporting.** Markdown to stdout, plus `-o report.json`, `-o report.md` and `-o report.html` (self-contained page). `--fail-on high` returns exit code 2 so the scan can gate a CI pipeline.

When Nmap cannot match a service signature it only guesses the name from its port table. The parser then inspects Nmap's raw fingerprint and, if the service replied with HTTP, treats it as a web server so the header checks still run.

## Install

Requires Python 3.10+. Nmap on your `PATH` is strongly recommended; without it VulnScanner falls back to a built-in socket scanner that finds open ports but cannot detect versions, so only port-based rules apply. There are no other runtime dependencies.

```bash
git clone https://github.com/aayan0620/network-vuln-scanner.git
cd network-vuln-scanner
pip install -e ".[dev]"
```

## Usage

```bash
vulnscanner                                   # scan 127.0.0.1, top 100 ports
vulnscanner 127.0.0.1 -p 22,80,443,8000-8100  # explicit ports
vulnscanner 192.168.56.0/28 --scope scope.txt -o report.html -o report.json
vulnscanner --from-xml old_scan.xml -o report.md   # analyze an existing Nmap XML file (no network traffic)
vulnscanner --no-active                        # Nmap only, no follow-up connections
vulnscanner --fail-on high                     # exit 2 if anything is high or critical
```

## Try it against the included lab

`lab/vulnerable_lab.py` starts six deliberately weak fake services, bound to 127.0.0.1 only, so you can see real findings without touching any network:

| Port | Service |
|---|---|
| 2121 | FTP that accepts anonymous login |
| 2323 | Telnet login banner |
| 6379 | Redis that answers without a password |
| 8080 | HTTP with no security headers and a version banner |
| 8081 | HTTP with security headers (the "fixed" comparison) |
| 8443 | HTTPS with a self-signed certificate |

```bash
python lab/vulnerable_lab.py &
vulnscanner 127.0.0.1 -p 2121,2323,6379,8080,8081,8443 -o report.html
```

### Results

Measured on December 9, 2026 with Nmap 7.94 on Linux. The full reports are in [`examples/`](examples/) ([HTML](examples/lab_report.html), [Markdown](examples/lab_report.md), [JSON](examples/lab_report.json)).

- 6 of 6 lab ports found open and identified (one via the HTTP fingerprint fallback)
- 16 findings: 1 critical, 5 high, 8 medium, 2 low
- Host risk score 10.0 / 10
- Scan time about 26 seconds, almost all of it Nmap version detection
- The hardened server on 8081 produced only the cleartext-HTTP finding; the weak server on 8080 produced four

| Severity | Finding | Port |
|---|---|---|
| Critical 9.8 | Redis accepts commands without authentication | 6379 |
| High 8.8 | Telnet exposes a cleartext remote shell | 2323 |
| High 8.1 | CVE-2022-22720: Apache < 2.4.53 HTTP request smuggling | 8080, 8443 |
| High 7.5 | FTP allows anonymous login | 2121 |
| High 7.3 | Redis is reachable over the network | 6379 |
| Medium | FTP cleartext, vsftpd and Redis below baseline, missing security headers, self-signed certificate, cleartext HTTP | various |
| Low 2.6 | Web server discloses software version | 8080, 8443 |

## Scope and safety

- Loopback (`127.0.0.0/8`, `::1`) is always in scope. Every other target must appear in a scope file passed with `--scope`:

  ```text
  # scope.txt: hosts I am authorized to test
  192.168.56.0/24     # VirtualBox host-only lab network
  lab-server.local
  ```

- Ranges larger than 1,024 addresses are refused.
- Active checks only read: one HTTP `GET /`, one anonymous FTP login attempt, one Redis `PING`, one TLS handshake. No brute forcing, no exploit payloads, no writes.
- `--from-xml` never contacts the hosts in the file.

## Project layout

```text
main.py                 run from a checkout (python main.py ...)
scanner/
  scope.py          target authorization (loopback + scope file)
  nmap_scanner.py   Nmap command builder and XML parser, HTTP fingerprint fallback
  port_scanner.py   socket scanner used when Nmap is not installed
  vulns_db.py       known-CVE table
  vuln_checker.py   CVE matching
  rules.py          exposure rules and version baselines
  checks.py         active follow-up checks
  scoring.py        host risk aggregation
  report.py         JSON / Markdown / HTML output
  reporter.py       colored console output
  cli.py            command-line interface
lab/vulnerable_lab.py   local fake services for testing
tests/                  27 pytest tests (parsing, CVE matching, rules, scoring, scope, checks against lab services, reports, CLI)
examples/               reports from the lab scan above
```

## Tests

```bash
pytest -q
```

CI runs the unit tests on Python 3.10 and 3.12, then starts the lab, scans it with real Nmap and checks the report.

## Limitations

- The CVE table is small and hand-maintained; it is not a full vulnerability feed such as the NVD.
- TCP only; UDP services such as SNMP are only scored if you scan them yourself and pass the XML in with `--from-xml`.
- Risk scores are heuristics meant for prioritizing, not a replacement for a full assessment.

## License

MIT
