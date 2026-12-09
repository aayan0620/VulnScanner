import json
import socketserver
import sys
import threading
from pathlib import Path

import pytest

from scanner import checks
from scanner.cli import main
from scanner.report import build_report, to_html, to_markdown
from scanner.rules import Finding, evaluate_host, severity_for
from scanner.nmap_scanner import Host, Service, build_command, parse_nmap_xml
from scanner.scope import Scope, ScopeError
from scanner.scoring import host_risk

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).parent / "fixtures"
sys.path.insert(0, str(ROOT / "lab"))
import vulnerable_lab as lab  # noqa: E402


def lab_scan():
    return parse_nmap_xml((FIXTURES / "lab_scan.xml").read_text())


# ---------------------------------------------------------------- scope

def test_loopback_allowed_by_default():
    assert Scope().resolve("127.0.0.1") == ["127.0.0.1"]


@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.1.10", "10.0.0.0/30"])
def test_non_loopback_refused_without_scope_file(target):
    with pytest.raises(ScopeError):
        Scope().resolve(target)


def test_scope_file_authorizes_cidr(tmp_path):
    f = tmp_path / "scope.txt"
    f.write_text("# my home lab\n192.168.56.0/29\n")
    assert Scope.from_file(f).resolve("192.168.56.0/30") == ["192.168.56.1", "192.168.56.2"]
    with pytest.raises(ScopeError):
        Scope.from_file(f).resolve("192.168.57.1")


def test_huge_ranges_refused(tmp_path):
    f = tmp_path / "scope.txt"
    f.write_text("10.0.0.0/8\n")
    with pytest.raises(ScopeError, match="1024"):
        Scope.from_file(f).resolve("10.0.0.0/16")


# ---------------------------------------------------------------- nmap parsing

def test_command_is_unprivileged_connect_scan():
    cmd = build_command(["127.0.0.1"], top_ports=100)
    assert cmd[:3] == ["nmap", "-sT", "-sV"]
    assert "--top-ports" in cmd and "100" in cmd


def test_parse_lab_scan():
    scan = lab_scan()
    assert scan.ports_scanned == 6
    svcs = {s.port: s for s in scan.hosts[0].services}
    assert svcs[2121].product == "vsftpd" and svcs[2121].version == "3.0.3"
    assert svcs[2323].name == "telnet"
    assert svcs[6379].name == "redis"
    assert svcs[8443].tunnel == "ssl"


def test_unrecognized_http_service_falls_back_to_http():
    scan = parse_nmap_xml((FIXTURES / "unrecognized_http.xml").read_text())
    svc = scan.hosts[0].services[0]
    assert svc.port == 8081 and svc.name == "http"


# ---------------------------------------------------------------- rules + scoring

def test_passive_rules_on_lab_scan():
    findings = evaluate_host(lab_scan().hosts[0])
    ids = {(f.rule_id, f.port) for f in findings}
    assert ("NV-001", 2323) in ids          # telnet
    assert ("NV-002", 2121) in ids          # ftp cleartext
    assert ("NV-006", 6379) in ids          # redis exposed
    assert ("NV-011", 8080) in ids          # plain http
    assert ("NV-011", 8443) not in ids      # https is not cleartext
    assert ("NV-100", 2121) in ids          # vsftpd below baseline


def test_port_fallback_only_when_service_unknown():
    host = Host("127.0.0.1", services=[Service(23, "tcp", "open", name="unknown"),
                                       Service(21, "tcp", "open", name="ssh")])
    rules = {f.rule_id for f in evaluate_host(host)}
    assert "NV-001" in rules and "NV-002" not in rules


def test_severity_bands():
    assert [severity_for(s) for s in (9.8, 7.0, 4.0, 2.6, 0.0)] == ["critical", "high", "medium", "low", "info"]


def test_host_risk_aggregation():
    mk = lambda s: Finding("X", "t", s, "h", 1, "s", "e", "m")
    assert host_risk("h", []).score == 0.0
    assert host_risk("h", [mk(5.0)]).score == 5.0
    assert host_risk("h", [mk(5.0), mk(4.0), mk(2.0)]).score == 5.3  # one extra medium
    assert host_risk("h", [mk(9.8), mk(8.8), mk(7.5)]).score == 10.0  # capped


# ---------------------------------------------------------------- active checks against lab services

@pytest.fixture
def serve():
    started = []

    def _serve(server_cls, handler):
        srv = server_cls(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        started.append(srv)
        return srv.server_address[1]

    yield _serve
    for srv in started:
        srv.shutdown()
        srv.server_close()


def test_ftp_anonymous_detected(serve):
    port = serve(lab.ThreadedTCP, lab.FTPHandler)
    found = checks.check_ftp_anonymous("127.0.0.1", Service(port, "tcp", "open", name="ftp"))
    assert [f.rule_id for f in found] == ["NV-303"]


def test_redis_noauth_detected(serve):
    port = serve(lab.ThreadedTCP, lab.RedisHandler)
    found = checks.check_redis_noauth("127.0.0.1", Service(port, "tcp", "open", name="redis"))
    assert found and found[0].severity == "critical"


def test_http_headers_weak_vs_hardened(serve):
    weak = serve(lab.ThreadedHTTP, lab.WeakHTTP)
    hard = serve(lab.ThreadedHTTP, lab.HardenedHTTP)
    weak_ids = {f.rule_id for f in checks.check_http_headers("127.0.0.1", Service(weak, "tcp", "open", name="http"))}
    hard_ids = {f.rule_id for f in checks.check_http_headers("127.0.0.1", Service(hard, "tcp", "open", name="http"))}
    assert weak_ids == {"NV-301", "NV-302"}
    assert hard_ids == set()


def test_checks_handle_closed_port():
    svc = Service(1, "tcp", "open", name="ftp")
    assert checks.check_ftp_anonymous("127.0.0.1", svc) == []
    assert checks.check_redis_noauth("127.0.0.1", svc) == []


# ---------------------------------------------------------------- reports + CLI

def test_html_report_escapes_untrusted_banners():
    scan = lab_scan()
    evil = Finding("X", "<script>alert(1)</script>", 5.0, "127.0.0.1", 80, "<b>", "e", "m")
    html = to_html(build_report(scan, [evil], [host_risk("127.0.0.1", [evil])]))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_cli_from_xml_writes_reports(tmp_path, capsys):
    out_json, out_md, out_html = tmp_path / "r.json", tmp_path / "r.md", tmp_path / "r.html"
    code = main(["--from-xml", str(FIXTURES / "lab_scan.xml"),
                 "-o", str(out_json), "-o", str(out_md), "-o", str(out_html)])
    assert code == 0
    data = json.loads(out_json.read_text())
    assert data["summary"]["open_ports"] == 6
    assert data["summary"]["overall_risk"] >= 9.0
    assert "Findings and recommended mitigations" in out_md.read_text()
    assert out_html.read_text().startswith("<!DOCTYPE html>")


def test_cli_fail_on_threshold():
    assert main(["--from-xml", str(FIXTURES / "lab_scan.xml"), "--fail-on", "high"]) == 2
    assert main(["--from-xml", str(FIXTURES / "unrecognized_http.xml"), "--fail-on", "high"]) == 0


def test_cli_refuses_out_of_scope_target(capsys):
    assert main(["8.8.8.8"]) == 1
    assert "not in scope" in capsys.readouterr().err


def test_markdown_report_lists_every_finding():
    scan = lab_scan()
    findings = evaluate_host(scan.hosts[0])
    md = to_markdown(build_report(scan, findings, [host_risk("127.0.0.1", findings)]))
    assert md.count("### ") == len(findings)


# ---------------------------------------------------------------- CVE matching and fallback scanner

from scanner.port_scanner import PortScanner  # noqa: E402
from scanner.vuln_checker import VulnChecker, merge_findings  # noqa: E402


def test_cve_matching_on_lab_scan():
    host = lab_scan().hosts[0]
    cves = {(f.rule_id, f.port) for f in VulnChecker().check(host)}
    assert ("CVE-2022-22720", 8080) in cves      # Apache 2.4.41 < 2.4.53
    assert not any(port == 2121 for _, port in cves)  # vsftpd 3.0.3 is not 2.3.4


def test_cve_replaces_generic_baseline_finding_on_same_port():
    host = lab_scan().hosts[0]
    merged = merge_findings(evaluate_host(host), VulnChecker().check(host))
    assert not any(f.rule_id == "NV-100" and f.port == 8080 for f in merged)
    assert any(f.rule_id == "NV-100" and f.port == 2121 for f in merged)  # no CVE there, baseline stays


def test_cve_needs_a_version():
    svc = Service(22, "tcp", "open", name="ssh", product="OpenSSH")
    assert VulnChecker().check_service("127.0.0.1", svc) == []


def test_fallback_socket_scanner(serve):
    port = serve(lab.ThreadedHTTP, lab.WeakHTTP)
    result = PortScanner(timeout=0.5).scan(["127.0.0.1"], [port, 1])
    assert [s.port for s in result.hosts[0].services] == [port]


def test_legacy_json_flag(tmp_path):
    out = tmp_path / "r.json"
    assert main(["--from-xml", str(FIXTURES / "lab_scan.xml"), "--json", str(out)]) == 0
    assert json.loads(out.read_text())["summary"]["open_ports"] == 6
