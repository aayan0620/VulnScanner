# Network Vulnerability Scan Report

Generated 2026-12-09T23:51:16+00:00 with Nmap 7.94SVN  
Command: `nmap -sT -sV --version-intensity=5 -Pn -T4 --open -oX - -p 2121,2323,6379,8080,8081,8443 127.0.0.1`

## Summary

- Hosts scanned: 1 (6 TCP ports each)
- Open ports: 6
- Findings: 16 (1 critical, 5 high, 8 medium, 2 low)
- Overall risk score: **10.0 / 10**

## Hosts

| Host | Risk | Severity | Open ports |
|---|---|---|---|
| 127.0.0.1 | 10.0 | critical | 2121/ftp, 2323/telnet, 6379/redis, 8080/http, 8081/http, 8443/http |

## Findings and recommended mitigations

### 1. [CRITICAL 9.8] Redis accepts commands without authentication

- **Where:** 127.0.0.1:6379 (Redis key-value store 6.0.16)
- **Rule:** NV-304 (active check)
- **Evidence:** Unauthenticated PING returned +PONG
- **Mitigation:** Set 'requirepass' or ACL users, enable protected-mode and bind to a private interface.
- **References:** https://redis.io/docs/latest/operate/oss_and_stack/management/security/

### 2. [HIGH 8.8] Telnet exposes a cleartext remote shell

- **Where:** 127.0.0.1:2323 (telnet)
- **Rule:** NV-001 (passive check)
- **Evidence:** tcp/2323 open, Nmap identified 'telnet'
- **Mitigation:** Disable Telnet and use SSH with key-based authentication.
- **References:** https://attack.mitre.org/techniques/T1040/

### 3. [HIGH 8.1] Apache HTTP < 2.4.53: HTTP request smuggling

- **Where:** 127.0.0.1:8080 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** CVE-2022-22720 (passive check)
- **Evidence:** Detected version 'Apache httpd 2.4.41 ((Ubuntu))' matches CVE-2022-22720
- **Mitigation:** Upgrade apache to a release that fixes CVE-2022-22720 and apply vendor patches.
- **References:** https://nvd.nist.gov/vuln/detail/CVE-2022-22720

### 4. [HIGH 8.1] Apache HTTP < 2.4.53: HTTP request smuggling

- **Where:** 127.0.0.1:8443 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** CVE-2022-22720 (passive check)
- **Evidence:** Detected version 'Apache httpd 2.4.41 ((Ubuntu))' matches CVE-2022-22720
- **Mitigation:** Upgrade apache to a release that fixes CVE-2022-22720 and apply vendor patches.
- **References:** https://nvd.nist.gov/vuln/detail/CVE-2022-22720

### 5. [HIGH 7.5] FTP allows anonymous login

- **Where:** 127.0.0.1:2121 (vsftpd 3.0.3)
- **Rule:** NV-303 (active check)
- **Evidence:** Login as 'anonymous' was accepted
- **Mitigation:** Disable anonymous FTP (e.g. 'anonymous_enable=NO' in vsftpd) unless it is a deliberate public mirror.
- **References:** https://attack.mitre.org/techniques/T1078/001/

### 6. [HIGH 7.3] Redis is reachable over the network

- **Where:** 127.0.0.1:6379 (Redis key-value store 6.0.16)
- **Rule:** NV-006 (passive check)
- **Evidence:** tcp/6379 open, Nmap identified 'redis'
- **Mitigation:** Bind Redis to localhost or a private interface, enable protected-mode and requirepass/ACLs.
- **References:** https://redis.io/docs/latest/operate/oss_and_stack/management/security/

### 7. [MEDIUM 5.9] FTP transmits credentials in cleartext

- **Where:** 127.0.0.1:2121 (vsftpd 3.0.3)
- **Rule:** NV-002 (passive check)
- **Evidence:** tcp/2121 open, Nmap identified 'ftp'
- **Mitigation:** Replace FTP with SFTP or FTPS; if FTP must stay, restrict it to a management network.
- **References:** https://attack.mitre.org/techniques/T1040/

### 8. [MEDIUM 5.3] vsftpd 3.0.3 is below the recommended baseline

- **Where:** 127.0.0.1:2121 (vsftpd 3.0.3)
- **Rule:** NV-100 (passive check)
- **Evidence:** Version banner '3.0.3' < 3.0.5. vsftpd releases before 3.0.5 are outdated.
- **Mitigation:** Upgrade vsftpd to 3.0.5 or later and subscribe to vendor advisories.

### 9. [MEDIUM 5.3] Redis 6.0.16 is below the recommended baseline

- **Where:** 127.0.0.1:6379 (Redis key-value store 6.0.16)
- **Rule:** NV-100 (passive check)
- **Evidence:** Version banner '6.0.16' < 7.2. Redis releases before 7.2 are out of support.
- **Mitigation:** Upgrade Redis to 7.2 or later and subscribe to vendor advisories.

### 10. [MEDIUM 5.3] HTTP security headers missing

- **Where:** 127.0.0.1:8443 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** NV-301 (active check)
- **Evidence:** Missing: strict-transport-security, content-security-policy, x-frame-options, x-content-type-options, referrer-policy
- **Mitigation:** Add the missing headers in the web server or app config: strict-transport-security: Enforces HTTPS on future visits (HSTS). content-security-policy: Restricts where scripts and other resources may load from. x-frame-options: Prevents clickjacking by controlling framing. x-content-type-options: Stops MIME-type sniffing (should be 'nosniff'). referrer-policy: Limits how much URL information is leaked in the Referer header.
- **References:** https://owasp.org/www-project-secure-headers/

### 11. [MEDIUM 5.3] TLS certificate is not trusted

- **Where:** 127.0.0.1:8443 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** NV-306 (active check)
- **Evidence:** Certificate verification failed: self-signed certificate
- **Mitigation:** Install a certificate from a trusted CA (e.g. Let's Encrypt) and renew it before expiry.

### 12. [MEDIUM 5.0] HTTP security headers missing

- **Where:** 127.0.0.1:8080 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** NV-301 (active check)
- **Evidence:** Missing: content-security-policy, x-frame-options, x-content-type-options, referrer-policy
- **Mitigation:** Add the missing headers in the web server or app config: content-security-policy: Restricts where scripts and other resources may load from. x-frame-options: Prevents clickjacking by controlling framing. x-content-type-options: Stops MIME-type sniffing (should be 'nosniff'). referrer-policy: Limits how much URL information is leaked in the Referer header.
- **References:** https://owasp.org/www-project-secure-headers/

### 13. [MEDIUM 4.3] Web service is served over unencrypted HTTP

- **Where:** 127.0.0.1:8080 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** NV-011 (passive check)
- **Evidence:** tcp/8080 open, Nmap identified 'http'
- **Mitigation:** Serve the site over HTTPS and redirect HTTP to HTTPS with HSTS.
- **References:** https://owasp.org/www-project-secure-headers/

### 14. [MEDIUM 4.3] Web service is served over unencrypted HTTP

- **Where:** 127.0.0.1:8081 ((identified from raw HTTP response))
- **Rule:** NV-011 (passive check)
- **Evidence:** tcp/8081 open, Nmap identified 'http'
- **Mitigation:** Serve the site over HTTPS and redirect HTTP to HTTPS with HSTS.
- **References:** https://owasp.org/www-project-secure-headers/

### 15. [LOW 2.6] Web server discloses software version

- **Where:** 127.0.0.1:8080 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** NV-302 (active check)
- **Evidence:** Server: 'Apache/2.4.41 (Ubuntu)', X-Powered-By: 'PHP/7.4.3'
- **Mitigation:** Hide version banners (e.g. 'ServerTokens Prod' in Apache, 'server_tokens off' in nginx).

### 16. [LOW 2.6] Web server discloses software version

- **Where:** 127.0.0.1:8443 (Apache httpd 2.4.41 ((Ubuntu)))
- **Rule:** NV-302 (active check)
- **Evidence:** Server: 'Apache/2.4.41 (Ubuntu)', X-Powered-By: 'PHP/7.4.3'
- **Mitigation:** Hide version banners (e.g. 'ServerTokens Prod' in Apache, 'server_tokens off' in nginx).
