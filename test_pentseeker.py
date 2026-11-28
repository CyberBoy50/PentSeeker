#!/usr/bin/env python3
"""Tests for PentSeeker.

A tiny local HTTP server stands in as the scan target: some routes are
deliberately insecure (missing headers, reflected input, SQL errors,
traversal, open redirect, exposed .env/.git) and one route (``/secure``)
is deliberately clean, so both positive and negative cases are exercised
without ever touching the network.
"""

import datetime as _dt
import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pentseeker
from pentseeker import (
    Finding, HttpResponse, advisor_summary, build_parser, check_cookies,
    check_http_methods, check_security_headers, check_server_disclosure,
    check_tls, count_by_severity, days_until_expiry, discover_api_endpoints,
    discover_endpoints, fetch_url, join_url, load_openapi_spec,
    normalize_headers, parse_headers, parse_openapi_spec,
    probe_allowed_methods, probe_injection, render_json, render_text,
    run_scan, score_findings, with_query,
)

HERE = os.path.dirname(os.path.abspath(__file__))
SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; object-src 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output quiet
        pass

    def send_response(self, code, message=None):
        # No Server header at all: the test server must not leak one.
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def _send(self, status, body, ctype="text/plain", extra=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_OPTIONS(self):
        path = urlsplit(self.path).path
        allow = ("GET, HEAD, OPTIONS" if path == "/secure"
                 else "GET, POST, PUT, DELETE, TRACE, OPTIONS")
        self.send_response(200)
        self.send_header("Allow", allow)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def do_PUT(self):
        self._route()

    def do_DELETE(self):
        self._route()

    def do_TRACE(self):
        self._route()

    def _route(self):
        parts = urlsplit(self.path)
        path, qs = parts.path, parse_qs(parts.query)
        first = lambda name: qs.get(name, [""])[0]

        if path == "/":
            if ".." in first("file"):
                return self._send(200, "root:x:0:0:root:/root:/bin/bash\n")
            if "'" in first("id"):
                return self._send(
                    500, "You have an error in your SQL syntax near ''1'''")
            if first("next") or first("redirect") or first("url"):
                return self._send(302, "", "text/html",
                                  {"Location": "https://evil.example.com/x"})
            body = f"<html><body>results for {first('q')}</body></html>"
            return self._send(200, body, "text/html")

        if path == "/secure":
            extra = dict(SECURE_HEADERS)
            extra["Set-Cookie"] = ("session=abc123; Secure; HttpOnly; "
                                   "SameSite=Lax")
            return self._send(200, "<html><body>ok</body></html>",
                              "text/html", extra)

        if path == "/leaky":
            extra = {"Server": "nginx/1.25.4", "X-Powered-By": "PHP/8.1.2",
                     "Set-Cookie": "sess=xyz"}
            return self._send(200, "leaky", "text/html", extra)

        if path == "/admin":
            return self._send(200, "admin panel")
        if path == "/.env":
            return self._send(200, "DB_PASSWORD=hunter2")
        if path == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main")
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin")
        if path == "/secret":
            return self._send(401, "login required")
        if path == "/forbidden":
            return self._send(403, "forbidden")
        if path == "/api/users":
            return self._send(200, '{"users": []}', "application/json")
        if path == "/api/admin":
            return self._send(401, "login required")
        return self._send(404, "not found")


class _ServerMixin:
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()


# ---------------------------------------------------------------------------
# Helpers / plumbing
# ---------------------------------------------------------------------------

class TestHelpers(unittest.TestCase):
    def test_normalize_headers_folds_case_and_duplicates(self):
        out = normalize_headers([("Content-Type", "text/html"),
                                 ("CONTENT-TYPE", "charset=utf-8"),
                                 ("X-Test", "1")])
        self.assertEqual(out["content-type"], "text/html, charset=utf-8")
        self.assertEqual(out["x-test"], "1")

    def test_normalize_headers_accepts_mapping_and_none(self):
        self.assertEqual(normalize_headers({"A": "b"}), {"a": "b"})
        self.assertEqual(normalize_headers(None), {})

    def test_join_url_keeps_base_path(self):
        self.assertEqual(join_url("http://h:1/app", "/admin"),
                         "http://h:1/app/admin")
        self.assertEqual(join_url("http://h:1/app/", "admin"),
                         "http://h:1/app/admin")

    def test_with_query_merges_params(self):
        url = with_query("http://h/x?a=1", {"b": "2"})
        self.assertIn("a=1", url)
        self.assertIn("b=2", url)

    def test_finding_rejects_unknown_severity(self):
        with self.assertRaises(ValueError):
            Finding("t", "Bogus", "c", "u", "d", "f")

    def test_finding_to_dict_round_trips(self):
        finding = Finding("t", "Low", "c", "u", "d", "f", evidence="e",
                          cwe="CWE-1")
        data = finding.to_dict()
        self.assertEqual(data["title"], "t")
        self.assertEqual(data["cwe"], "CWE-1")
        self.assertTrue(data["id"].startswith("PS-"))

    def test_parse_headers_ok_and_bad(self):
        self.assertEqual(parse_headers(["X-Api-Key: abc", "A:B"]),
                         {"X-Api-Key": "abc", "A": "B"})
        with self.assertRaises(ValueError):
            parse_headers(["no-colon-here"])


# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

class TestSecurityHeaders(unittest.TestCase):
    def test_missing_all_headers_on_http(self):
        findings = check_security_headers("http://example.com", {})
        titles = [f.title for f in findings]
        self.assertEqual(len(findings), 5)  # HSTS skipped over plain HTTP
        self.assertTrue(any("content-security-policy" in t for t in titles))
        self.assertTrue(any("x-frame-options" in t for t in titles))
        self.assertFalse(any("strict-transport-security" in t
                             for t in titles))

    def test_missing_all_headers_on_https_includes_hsts(self):
        findings = check_security_headers("https://example.com", {})
        self.assertEqual(len(findings), 6)
        severities = {f.severity for f in findings}
        self.assertIn("Medium", severities)
        self.assertIn("Low", severities)

    def test_all_headers_present_is_clean(self):
        self.assertEqual(
            check_security_headers("https://example.com", SECURE_HEADERS), [])

    def test_csp_frame_ancestors_covers_missing_x_frame_options(self):
        headers = dict(SECURE_HEADERS)
        del headers["X-Frame-Options"]
        headers["Content-Security-Policy"] = ("default-src 'self'; "
                                              "frame-ancestors 'self'")
        titles = [f.title for f in
                  check_security_headers("https://example.com", headers)]
        self.assertFalse(any("x-frame-options" in t for t in titles))

    def test_csp_unsafe_inline_flagged(self):
        headers = dict(SECURE_HEADERS)
        headers["Content-Security-Policy"] = "script-src 'unsafe-inline'"
        findings = check_security_headers("https://example.com", headers)
        self.assertTrue(any("unsafe-inline" in f.title for f in findings))
        self.assertEqual(findings[0].severity, "Low")

    def test_hsts_short_max_age_flagged(self):
        headers = dict(SECURE_HEADERS)
        headers["Strict-Transport-Security"] = "max-age=86400"
        findings = check_security_headers("https://example.com", headers)
        self.assertTrue(any("max-age" in f.title for f in findings))

    def test_hsts_long_max_age_ok(self):
        headers = dict(SECURE_HEADERS)
        headers["Strict-Transport-Security"] = ("max-age=63072000; "
                                                "includeSubDomains")
        self.assertEqual(
            check_security_headers("https://example.com", headers), [])

    def test_header_names_are_case_insensitive(self):
        headers = {k.upper(): v for k, v in SECURE_HEADERS.items()}
        self.assertEqual(
            check_security_headers("https://example.com", headers), [])

    def test_every_finding_has_description_and_fix(self):
        for finding in check_security_headers("https://example.com", {}):
            self.assertTrue(finding.description)
            self.assertTrue(finding.fix)
            self.assertTrue(finding.cwe)


# ---------------------------------------------------------------------------
# Cookies + disclosure
# ---------------------------------------------------------------------------

class TestCookiesAndDisclosure(unittest.TestCase):
    def test_cookie_missing_all_flags_on_https(self):
        findings = check_cookies("https://example.com",
                                 {"Set-Cookie": "sess=1"})
        self.assertEqual(len(findings), 3)
        titles = " ".join(f.title for f in findings)
        self.assertIn("Secure", titles)
        self.assertIn("HttpOnly", titles)
        self.assertIn("SameSite", titles)

    def test_cookie_with_all_flags_is_clean(self):
        headers = {"Set-Cookie": "s=1; Secure; HttpOnly; SameSite=Lax"}
        self.assertEqual(check_cookies("https://example.com", headers), [])

    def test_cookie_on_http_does_not_require_secure(self):
        findings = check_cookies("http://example.com", {"Set-Cookie": "s=1"})
        self.assertEqual(len(findings), 2)
        self.assertFalse(any("Secure" in f.title for f in findings))

    def test_multiple_cookies_checked_individually(self):
        headers = {"Set-Cookie": ("good=1; Secure; HttpOnly; SameSite=Lax, "
                                  "bad=2")}
        findings = check_cookies("https://example.com", headers)
        self.assertEqual(len(findings), 3)
        self.assertTrue(all("bad" in f.title for f in findings))

    def test_server_version_disclosed_is_low(self):
        findings = check_server_disclosure(
            "http://example.com", {"Server": "nginx/1.25.4"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Low")
        self.assertIn("1.25.4", findings[0].evidence)

    def test_server_name_without_version_is_info(self):
        findings = check_server_disclosure(
            "http://example.com", {"Server": "nginx"})
        self.assertEqual(findings[0].severity, "Info")

    def test_no_disclosure_headers_is_clean(self):
        self.assertEqual(check_server_disclosure("http://example.com", {}), [])

    def test_x_powered_by_flagged(self):
        findings = check_server_disclosure(
            "http://example.com", {"X-Powered-By": "PHP/8.1.2"})
        self.assertEqual(len(findings), 1)


# ---------------------------------------------------------------------------
# HTTP methods
# ---------------------------------------------------------------------------

class TestHttpMethods(unittest.TestCase):
    def test_risky_methods_flagged(self):
        findings = check_http_methods(
            "http://example.com", {"GET", "TRACE", "PUT", "DELETE"})
        titles = [f.title for f in findings]
        self.assertTrue(any("TRACE" in t for t in titles))
        self.assertTrue(any("PUT" in t for t in titles))
        self.assertTrue(any("DELETE" in t for t in titles))
        self.assertTrue(any(f.severity == "Info" for f in findings))

    def test_safe_methods_only_info(self):
        findings = check_http_methods("http://example.com",
                                      {"GET", "HEAD", "OPTIONS"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Info")

    def test_empty_allowed_set_is_clean(self):
        self.assertEqual(check_http_methods("http://example.com", set()), [])


class TestLiveMethods(_ServerMixin, unittest.TestCase):
    def test_probe_allowed_methods_live(self):
        allowed = probe_allowed_methods(self.base, fetch=fetch_url)
        self.assertIn("TRACE", allowed)
        self.assertIn("PUT", allowed)
        self.assertIn("DELETE", allowed)

    def test_probe_allowed_methods_secure_route_is_safe(self):
        allowed = probe_allowed_methods(self.base + "/secure",
                                        fetch=fetch_url)
        self.assertNotIn("TRACE", allowed)
        self.assertNotIn("PUT", allowed)


# ---------------------------------------------------------------------------
# Endpoint discovery (live)
# ---------------------------------------------------------------------------

class TestDiscovery(_ServerMixin, unittest.TestCase):
    def test_env_file_is_high(self):
        findings, _ = discover_endpoints(self.base, ["/.env"], fetch=fetch_url)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "High")
        self.assertIn(".env", findings[0].title)

    def test_git_head_is_high(self):
        findings, _ = discover_endpoints(self.base, ["/.git/HEAD"],
                                         fetch=fetch_url)
        self.assertEqual(findings[0].severity, "High")

    def test_admin_is_medium(self):
        findings, _ = discover_endpoints(self.base, ["/admin"],
                                         fetch=fetch_url)
        self.assertEqual(findings[0].severity, "Medium")

    def test_robots_is_info(self):
        findings, _ = discover_endpoints(self.base, ["/robots.txt"],
                                         fetch=fetch_url)
        self.assertEqual(findings[0].severity, "Info")

    def test_404_is_ignored(self):
        findings, discovered = discover_endpoints(
            self.base, ["/no-such-path"], fetch=fetch_url)
        self.assertEqual(findings, [])
        self.assertEqual(discovered, [])

    def test_401_and_403_are_protected_info(self):
        findings, discovered = discover_endpoints(
            self.base, ["/secret", "/forbidden"], fetch=fetch_url)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.severity == "Info" for f in findings))
        self.assertEqual(len(discovered), 2)

    def test_discovered_urls_returned(self):
        _, discovered = discover_endpoints(self.base, ["/admin", "/nope"],
                                           fetch=fetch_url)
        self.assertEqual(discovered, [self.base + "/admin"])


# ---------------------------------------------------------------------------
# Injection probes (live)
# ---------------------------------------------------------------------------

class TestInjection(_ServerMixin, unittest.TestCase):
    def test_reflected_xss_is_high(self):
        findings = probe_injection([self.base], fetch=fetch_url)
        xss = [f for f in findings if "XSS" in f.title]
        self.assertEqual(len(xss), 1)
        self.assertEqual(xss[0].severity, "High")
        self.assertEqual(xss[0].cwe, "CWE-79")

    def test_sql_error_is_medium(self):
        findings = probe_injection([self.base], fetch=fetch_url)
        sqli = [f for f in findings if "SQL injection" in f.title]
        self.assertEqual(len(sqli), 1)
        self.assertEqual(sqli[0].severity, "Medium")

    def test_path_traversal_is_high(self):
        findings = probe_injection([self.base], fetch=fetch_url)
        trav = [f for f in findings if "traversal" in f.title.lower()]
        self.assertEqual(len(trav), 1)
        self.assertEqual(trav[0].severity, "High")

    def test_open_redirect_is_medium(self):
        findings = probe_injection([self.base], fetch=fetch_url)
        redir = [f for f in findings if "redirect" in f.title.lower()]
        self.assertEqual(len(redir), 1)
        self.assertEqual(redir[0].severity, "Medium")

    def test_all_four_probes_fire_on_vulnerable_root(self):
        findings = probe_injection([self.base], fetch=fetch_url)
        self.assertEqual(len(findings), 4)

    def test_secure_route_is_clean(self):
        findings = probe_injection([self.base + "/secure"], fetch=fetch_url)
        self.assertEqual(findings, [])

    def test_probe_handles_unreachable_target_gracefully(self):
        def dead_fetch(url, method="GET", **kwargs):
            raise ConnectionError("boom")
        self.assertEqual(probe_injection(["http://127.0.0.1:1/"],
                                         fetch=dead_fetch), [])


# ---------------------------------------------------------------------------
# OpenAPI discovery
# ---------------------------------------------------------------------------

class TestOpenAPI(unittest.TestCase):
    JSON_SPEC = json.dumps({
        "openapi": "3.0.0",
        "paths": {"/api/users": {"get": {}, "post": {}},
                  "/api/users/{id}": {"get": {}},
                  "/health": {"get": {}}}})

    def test_parse_json_spec(self):
        endpoints = parse_openapi_spec(self.JSON_SPEC)
        self.assertEqual(len(endpoints), 4)
        self.assertIn({"method": "GET", "path": "/api/users"}, endpoints)
        self.assertIn({"method": "POST", "path": "/api/users"}, endpoints)

    def test_parse_json_spec_keeps_path_params(self):
        endpoints = parse_openapi_spec(self.JSON_SPEC)
        self.assertIn({"method": "GET", "path": "/api/users/{id}"}, endpoints)

    def test_parse_yaml_fallback(self):
        yaml_spec = ("openapi: 3.0.0\npaths:\n  /api/users:\n    get: {}\n"
                     "  /api/items:\n    get: {}\ninfo:\n  title: x\n")
        endpoints = parse_openapi_spec(yaml_spec)
        self.assertEqual(endpoints, [{"method": "GET", "path": "/api/users"},
                                     {"method": "GET", "path": "/api/items"}])

    def test_parse_empty_spec(self):
        self.assertEqual(parse_openapi_spec("{}"), [])
        self.assertEqual(parse_openapi_spec("not json at all"), [])

    def test_load_spec_file(self):
        path = os.path.join(HERE, "fixtures", "sample-openapi.json")
        endpoints = load_openapi_spec(path)
        self.assertEqual(len(endpoints), 3)
        self.assertIn({"method": "GET", "path": "/api/users/{id}"}, endpoints)


class TestOpenAPILive(_ServerMixin, unittest.TestCase):
    def test_discover_api_endpoints_live(self):
        endpoints = [{"method": "GET", "path": "/api/users"},
                     {"method": "GET", "path": "/api/admin"},
                     {"method": "GET", "path": "/api/missing"}]
        findings, probed = discover_api_endpoints(self.base, endpoints,
                                                  fetch=fetch_url)
        by_title = {f.title: f for f in findings}
        reachable = [f for f in findings if "without authentication" in f.title]
        self.assertEqual(len(reachable), 1)
        self.assertEqual(reachable[0].severity, "Low")
        self.assertTrue(any("protected" in t for t in by_title))
        self.assertTrue(any("missing" in t for t in by_title))
        self.assertEqual(len(probed), 3)


# ---------------------------------------------------------------------------
# TLS helpers
# ---------------------------------------------------------------------------

class TestTLS(unittest.TestCase):
    def _cert(self, days_ahead):
        when = _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=days_ahead)
        return {"notAfter": when.strftime("%b %d %H:%M:%S %Y GMT")}

    def test_days_until_expiry_future(self):
        days = days_until_expiry(self._cert(365)["notAfter"])
        self.assertTrue(363 <= days <= 365)

    def test_days_until_expiry_invalid(self):
        self.assertIsNone(days_until_expiry("not a date"))

    def test_expired_cert_is_high(self):
        findings = check_tls("https://example.com",
                             cert=self._cert(-5))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "High")

    def test_expiring_soon_is_medium(self):
        findings = check_tls("https://example.com", cert=self._cert(10))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "Medium")

    def test_long_lived_cert_is_clean(self):
        self.assertEqual(check_tls("https://example.com",
                                   cert=self._cert(300)), [])

    def test_http_target_skips_tls(self):
        self.assertEqual(check_tls("http://example.com"), [])

    def test_old_tls_version_flagged(self):
        cert = self._cert(300)
        cert["_tls_version"] = "TLSv1.1"
        findings = check_tls("https://example.com", cert=cert)
        self.assertTrue(any("TLSv1.1" in f.title for f in findings))


# ---------------------------------------------------------------------------
# Scoring, advisor, rendering
# ---------------------------------------------------------------------------

def _mk(severity, title="t", category="c"):
    return Finding(title, severity, category, "http://x", "d", "f")


class TestScoringAdvisorRender(unittest.TestCase):
    def test_clean_score_is_100_a(self):
        self.assertEqual(score_findings([]), (100, "A"))

    def test_one_high_costs_25(self):
        self.assertEqual(score_findings([_mk("High")]), (75, "C"))

    def test_score_floors_at_zero(self):
        self.assertEqual(score_findings([_mk("Critical")] * 5)[0], 0)

    def test_grade_boundaries(self):
        self.assertEqual(score_findings([_mk("Low")]), (96, "A"))
        self.assertEqual(score_findings([_mk("Low")] * 3), (88, "B"))
        self.assertEqual(score_findings([_mk("Medium")] * 2), (80, "C"))
        self.assertEqual(score_findings([_mk("High")] * 2), (50, "D"))
        self.assertEqual(score_findings([_mk("Critical")] * 3), (0, "F"))

    def test_count_by_severity(self):
        counts = count_by_severity([_mk("High"), _mk("High"), _mk("Low")])
        self.assertEqual(counts["High"], 2)
        self.assertEqual(counts["Low"], 1)
        self.assertEqual(counts["Medium"], 0)

    def test_advisor_clean(self):
        notes = advisor_summary([])
        self.assertEqual(len(notes), 1)
        self.assertIn("No findings", notes[0])

    def test_advisor_chains_xss_and_missing_csp(self):
        findings = [_mk("High", "Possible reflected cross-site scripting (XSS)",
                        "injection"),
                    _mk("Medium", "Missing security header: "
                        "content-security-policy", "headers")]
        notes = advisor_summary(findings)
        self.assertTrue(any("CHAIN" in n and "XSS" in n for n in notes))
        self.assertTrue(any("Fix the 1" in n for n in notes))

    def test_advisor_notes_exposed_files_chain(self):
        findings = [_mk("High", "Exposed .env file", "endpoint-discovery")]
        notes = advisor_summary(findings)
        self.assertTrue(any("rotate" in n for n in notes))

    def test_render_text_contains_score_and_findings(self):
        from pentseeker import ScanReport
        rep = ScanReport(target="http://x", findings=[_mk("High", "Bad thing")],
                         score=75, grade="C",
                         counts=count_by_severity([_mk("High")]),
                         advisor_notes=["note"])
        text = render_text(rep)
        self.assertIn("75/100", text)
        self.assertIn("Bad thing", text)
        self.assertIn("AUTHORIZED USE ONLY", text)

    def test_render_json_is_valid(self):
        from pentseeker import ScanReport
        rep = ScanReport(target="http://x", findings=[_mk("Low")],
                         score=96, grade="B",
                         counts=count_by_severity([_mk("Low")]),
                         advisor_notes=[])
        data = json.loads(render_json(rep))
        self.assertEqual(data["tool"], "PentSeeker")
        self.assertEqual(data["score"], 96)
        self.assertEqual(len(data["findings"]), 1)

    def test_sorted_findings_worst_first(self):
        from pentseeker import ScanReport
        findings = [_mk("Low"), _mk("High"), _mk("Medium")]
        rep = ScanReport(target="http://x", findings=findings, score=0,
                         grade="F", counts={}, advisor_notes=[])
        order = [f.severity for f in rep.sorted_findings()]
        self.assertEqual(order, ["High", "Medium", "Low"])


# ---------------------------------------------------------------------------
# Live fetch + full scan
# ---------------------------------------------------------------------------

class TestLiveFetchAndScan(_ServerMixin, unittest.TestCase):
    def test_fetch_url_returns_200_and_body(self):
        resp = fetch_url(self.base + "/admin")
        self.assertEqual(resp.status, 200)
        self.assertIn("admin panel", resp.body)

    def test_fetch_url_returns_404_not_exception(self):
        resp = fetch_url(self.base + "/nope")
        self.assertEqual(resp.status, 404)

    def test_fetch_url_does_not_follow_redirects(self):
        resp = fetch_url(self.base + "/?next=https://evil.example.com/x")
        self.assertEqual(resp.status, 302)
        self.assertIn("evil.example.com", resp.header("location"))

    def test_fetch_url_rejects_bad_scheme(self):
        with self.assertRaises(ValueError):
            fetch_url("ftp://example.com/x")

    def test_full_scan_vulnerable_root(self):
        report = run_scan(self.base, check_tls_live=False)
        self.assertEqual(report.target, self.base)
        self.assertEqual(report.score, 0)
        self.assertEqual(report.grade, "F")
        self.assertEqual(report.counts["High"], 4)
        self.assertTrue(any("XSS" in f.title for f in report.findings))
        self.assertTrue(any(".env" in f.title for f in report.findings))
        self.assertTrue(report.advisor_notes)
        self.assertGreater(report.endpoints_probed, 30)

    def test_full_scan_secure_route_is_clean(self):
        report = run_scan(self.base + "/secure", check_tls_live=False)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        # The only finding is the informational "methods enumerated" note.
        self.assertTrue(all(f.severity == "Info" for f in report.findings))
        self.assertEqual(report.counts["High"], 0)
        self.assertEqual(report.counts["Medium"], 0)
        self.assertEqual(report.counts["Low"], 0)

    def test_full_scan_unreachable_target_raises(self):
        with self.assertRaises(RuntimeError):
            run_scan("http://127.0.0.1:1/", check_tls_live=False)

    def test_full_scan_with_openapi_endpoints(self):
        endpoints = load_openapi_spec(
            os.path.join(HERE, "fixtures", "sample-openapi.json"))
        report = run_scan(self.base, openapi_endpoints=endpoints,
                          check_tls_live=False)
        self.assertTrue(any(f.category == "api-discovery"
                            for f in report.findings))

    def test_full_scan_with_custom_wordlist(self):
        wordlist = ["/admin", "/.env"]
        report = run_scan(self.base, wordlist=wordlist, check_tls_live=False)
        self.assertTrue(any("/admin" in f.target for f in report.findings))


# ---------------------------------------------------------------------------
# CLI (subprocess, end to end)
# ---------------------------------------------------------------------------

class TestCLI(_ServerMixin, unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, "pentseeker.py", *args],
            cwd=HERE, capture_output=True, text=True, timeout=120)

    def test_cli_requires_confirmation(self):
        result = self._run(self.base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("--confirm-authorized", result.stderr)

    def test_cli_version(self):
        result = self._run("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn(pentseeker.__version__, result.stdout)

    def test_cli_bad_url(self):
        result = self._run("not-a-url", "--confirm-authorized")
        self.assertEqual(result.returncode, 1)

    def test_cli_scan_text(self):
        result = self._run(self.base, "--confirm-authorized",
                           "--no-tls-check")
        self.assertEqual(result.returncode, 0)
        self.assertIn("PentSeeker", result.stdout)
        self.assertIn("Score", result.stdout)
        self.assertIn("AUTHORIZED USE ONLY", result.stdout)

    def test_cli_scan_json(self):
        result = self._run(self.base, "--confirm-authorized",
                           "--no-tls-check", "--output", "json")
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data["tool"], "PentSeeker")
        self.assertIn("findings", data)
        self.assertEqual(data["target"], self.base)

    def test_cli_ci_fails_on_high(self):
        result = self._run(self.base, "--confirm-authorized",
                           "--no-tls-check", "--ci")
        self.assertEqual(result.returncode, 2)
        self.assertIn("CI FAIL", result.stderr)

    def test_cli_ci_passes_on_secure_route(self):
        result = self._run(self.base + "/secure", "--confirm-authorized",
                           "--no-tls-check", "--ci")
        self.assertEqual(result.returncode, 0)
        self.assertIn("CI PASS", result.stderr)

    def test_cli_ci_fail_on_low_still_passes_clean_target(self):
        # /secure has only an Info finding (methods enumerated), which is
        # below even the "low" threshold, so --fail-on low still passes.
        result = self._run(self.base + "/secure", "--confirm-authorized",
                           "--no-tls-check", "--ci", "--fail-on", "low")
        self.assertEqual(result.returncode, 0)

    def test_cli_openapi_option(self):
        spec = os.path.join(HERE, "fixtures", "sample-openapi.json")
        result = self._run(self.base, "--confirm-authorized",
                           "--no-tls-check", "--openapi", spec)
        self.assertEqual(result.returncode, 0)
        self.assertIn("API endpoint", result.stdout)

    def test_cli_wordlist_option(self):
        wordlist = os.path.join(HERE, "fixtures", "custom-wordlist.txt")
        result = self._run(self.base, "--confirm-authorized",
                           "--no-tls-check", "--wordlist", wordlist)
        self.assertEqual(result.returncode, 0)
        self.assertIn(".env", result.stdout)

    def test_cli_out_file(self):
        out_path = os.path.join(HERE, "fixtures", "_test-report.txt")
        try:
            result = self._run(self.base, "--confirm-authorized",
                               "--no-tls-check", "--out", out_path)
            self.assertEqual(result.returncode, 0)
            with open(out_path, encoding="utf-8") as handle:
                self.assertIn("PentSeeker", handle.read())
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)

    def test_cli_missing_openapi_file_errors(self):
        result = self._run(self.base, "--confirm-authorized",
                           "--openapi", "/no/such/spec.json")
        self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
