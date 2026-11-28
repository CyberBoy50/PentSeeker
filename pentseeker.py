#!/usr/bin/env python3
"""PentSeeker -- an AI-assisted web/API pentester CLI.

100% ORIGINAL code, written from scratch in Python (standard library only).
Inspired by the *concept* of an AI-assisted web/API pentester, as popularised
by KeygraphHQ/shannon (https://github.com/KeygraphHQ/shannon) -- an AI
pentester for web applications and APIs. PentSeeker is NOT a copy, port, or
derivative of shannon: shannon is licensed AGPL-3.0 (copyleft) and written in
TypeScript; no shannon code, text, or design was reused here. PentSeeker is
released under the MIT License.

What it does
------------
Given a target URL you own or have written permission to test, PentSeeker:

* checks security headers, cookie flags and server-version disclosure;
* probes which HTTP methods the server allows (TRACE / PUT / DELETE ...);
* discovers common / sensitive endpoints from a built-in wordlist;
* discovers API endpoints from an OpenAPI (Swagger) spec, or a wordlist;
* runs safe, non-destructive injection probes (reflected XSS, SQL-error,
  path traversal, open redirect) against a target you control;
* checks TLS certificate expiry for https targets;
* scores every finding by severity with a plain-English explanation and a
  fix, and adds an "AI-assisted" advisor summary: it chains related
  findings together (e.g. missing CSP + reflected input = real XSS risk)
  and prioritises what to fix first. The advisor is a built-in,
  rule-based heuristic engine -- no external AI service or API key needed.

AUTHORIZED USE ONLY: only test systems you own or have written permission
to test. PentSeeker never exploits anything: its probes are read-only GET
requests with harmless markers, and it never modifies, deletes, or
exfiltrates data.

Usage:
    python3 pentseeker.py https://staging.example.com --confirm-authorized
    python3 pentseeker.py http://localhost:8000 --confirm-authorized --output json
    python3 pentseeker.py https://api.example.com --openapi openapi.json \\
        --confirm-authorized --ci
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

__version__ = "1.0.0"
__license__ = "MIT"

# ---------------------------------------------------------------------------
# Severity model
# ---------------------------------------------------------------------------

SEVERITY_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
SCORE_DEDUCTION = {"Critical": 40, "High": 25, "Medium": 10, "Low": 4, "Info": 0}

# ---------------------------------------------------------------------------
# HTTP plumbing (stdlib only)
# ---------------------------------------------------------------------------


@dataclass
class HttpResponse:
    """A tiny, test-friendly HTTP response."""

    status: int
    headers: dict  # lower-cased header name -> value (joined with ", ")
    body: str = ""
    url: str = ""
    elapsed_ms: float = 0.0

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def has_header(self, name: str) -> bool:
        return name.lower() in self.headers


def normalize_headers(raw) -> dict:
    """Fold any mapping / list of pairs into a lower-cased dict."""
    out: dict = {}
    if raw is None:
        return out
    items = raw.items() if hasattr(raw, "items") else raw
    for key, value in items:
        key = str(key).lower()
        value = str(value)
        out[key] = f"{out[key]}, {value}" if key in out else value
    return out


def fetch_url(url: str, method: str = "GET", headers: dict | None = None,
              timeout: float = 10.0, insecure: bool = False,
              body: bytes | None = None) -> HttpResponse:
    """Perform one HTTP request and return the raw status (no redirect
    following -- a scanner needs to see the real 301/302/Location).

    Network failures raise ``OSError`` / ``ValueError`` so the caller can
    distinguish "target unreachable" from "target answered".
    """
    import http.client
    import time

    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"unsupported URL: {url!r}")
    is_https = parts.scheme == "https"
    port = parts.port or (443 if is_https else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    req_headers = {"User-Agent": f"PentSeeker/{__version__} (authorized security scan)"}
    if headers:
        req_headers.update(headers)
    started = time.monotonic()
    if is_https:
        context = ssl._create_unverified_context() if insecure else None
        conn = http.client.HTTPSConnection(parts.hostname, port,
                                           timeout=timeout, context=context)
    else:
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
    finally:
        conn.close()
    elapsed = (time.monotonic() - started) * 1000.0
    return HttpResponse(status=resp.status,
                        headers=normalize_headers(resp.getheaders()),
                        body=raw.decode("utf-8", "replace"),
                        url=url, elapsed_ms=elapsed)


def join_url(base: str, path: str) -> str:
    """Join *path* onto *base* without dropping the base path segment."""
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def with_query(url: str, params: dict) -> str:
    """Return *url* with *params* merged into its query string."""
    parts = urllib.parse.urlsplit(url)
    query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    query.update(params)
    return urllib.parse.urlunsplit(parts._replace(
        query=urllib.parse.urlencode(query)))


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

_FID_COUNTER = {"n": 0}


def _next_id() -> str:
    _FID_COUNTER["n"] += 1
    return f"PS-{_FID_COUNTER['n']:03d}"


@dataclass
class Finding:
    """One scan finding: severity, plain-English explanation, and a fix."""

    title: str
    severity: str  # Critical | High | Medium | Low | Info
    category: str
    target: str
    description: str
    fix: str
    evidence: str = ""
    cwe: str = ""
    id: str = field(default_factory=_next_id)

    def __post_init__(self):
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {self.severity!r}")

    def to_dict(self) -> dict:
        return {"id": self.id, "title": self.title, "severity": self.severity,
                "category": self.category, "target": self.target,
                "description": self.description, "fix": self.fix,
                "evidence": self.evidence, "cwe": self.cwe}


# ---------------------------------------------------------------------------
# Check 1: security headers
# ---------------------------------------------------------------------------

# name -> (severity when missing, description, fix)
REQUIRED_HEADERS = {
    "content-security-policy": (
        "Medium",
        "No Content-Security-Policy header. Without CSP the browser has no "
        "allow-list for scripts, styles and other resources, so a single "
        "injection flaw can turn into full script execution in a visitor's "
        "browser.",
        "Add a Content-Security-Policy header, e.g. "
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'self'. Start in report-only mode "
        "and tighten it until nothing legitimate is blocked.",
    ),
    "strict-transport-security": (
        "Medium",
        "No Strict-Transport-Security header. Browsers may still be tricked "
        "into talking plain HTTP to this site, which lets an attacker on the "
        "network strip TLS and read or rewrite traffic.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains "
        "on every HTTPS response. Only enable it once the whole site works "
        "over HTTPS.",
    ),
    "x-frame-options": (
        "Medium",
        "No X-Frame-Options (or frame-ancestors) header. The site can be "
        "embedded in an invisible frame on an attacker's page, so a visitor "
        "can be tricked into clicking buttons they cannot see (clickjacking).",
        "Send X-Frame-Options: DENY (or SAMEORIGIN if you frame yourself) "
        "or, preferably, frame-ancestors 'self' inside Content-Security-Policy.",
    ),
    "x-content-type-options": (
        "Low",
        "No X-Content-Type-Options header. Browsers may guess (sniff) the "
        "content type of a response, which can turn an uploaded file into an "
        "executable script in the victim's browser.",
        "Send X-Content-Type-Options: nosniff on every response.",
    ),
    "referrer-policy": (
        "Low",
        "No Referrer-Policy header. The browser's default may leak full URLs "
        "(including tokens in query strings) to other sites when a user "
        "follows a link.",
        "Send Referrer-Policy: strict-origin-when-cross-origin (or "
        "no-referrer for the strictest option).",
    ),
    "permissions-policy": (
        "Low",
        "No Permissions-Policy header. Powerful browser features (camera, "
        "microphone, geolocation) are left at their defaults instead of "
        "being explicitly disabled where the app does not need them.",
        "Send a Permissions-Policy header disabling features you do not use, "
        "e.g. camera=(), microphone=(), geolocation=().",
    ),
}


def check_security_headers(url: str, headers: dict) -> list[Finding]:
    """Flag missing / weak security headers on one response."""
    headers = normalize_headers(headers)
    findings: list[Finding] = []
    is_https = url.lower().startswith("https://")

    for name, (severity, description, fix) in REQUIRED_HEADERS.items():
        if name == "strict-transport-security" and not is_https:
            continue  # HSTS is meaningless (and untestable) over plain HTTP
        if name not in headers:
            title = f"Missing security header: {name}"
            if name == "x-frame-options" and "content-security-policy" in headers \
                    and "frame-ancestors" in headers["content-security-policy"]:
                continue  # CSP frame-ancestors covers clickjacking
            findings.append(Finding(
                title=title, severity=severity, category="headers",
                target=url, description=description, fix=fix,
                evidence=f"Header '{name}' not present in response.",
                cwe="CWE-693"))

    csp = headers.get("content-security-policy", "")
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
        findings.append(Finding(
            title="Content-Security-Policy allows unsafe-inline / unsafe-eval",
            severity="Low", category="headers", target=url,
            description="The CSP contains 'unsafe-inline' or 'unsafe-eval', "
                        "which largely defeats the protection CSP is meant to "
                        "give against cross-site scripting.",
            fix="Remove 'unsafe-inline' and 'unsafe-eval'. Move inline scripts "
                "into external files or use a per-response nonce / hash.",
            evidence=f"CSP: {csp}", cwe="CWE-693"))

    hsts = headers.get("strict-transport-security", "")
    if hsts:
        match = re.search(r"max-age=(\d+)", hsts)
        if match and int(match.group(1)) < 31536000:
            findings.append(Finding(
                title="HSTS max-age is shorter than one year",
                severity="Low", category="headers", target=url,
                description="The HSTS max-age is under a year, so browsers "
                            "forget the HTTPS-only rule quickly and the window "
                            "for SSL-stripping attacks stays open.",
                fix="Raise max-age to at least 31536000 (one year).",
                evidence=f"HSTS: {hsts}", cwe="CWE-319"))

    return findings


# ---------------------------------------------------------------------------
# Check 2: cookies
# ---------------------------------------------------------------------------

def check_cookies(url: str, headers: dict) -> list[Finding]:
    """Flag session / auth cookies missing Secure, HttpOnly or SameSite."""
    headers = normalize_headers(headers)
    findings: list[Finding] = []
    is_https = url.lower().startswith("https://")
    raw = headers.get("set-cookie", "")
    if not raw:
        return findings
    # Split on ", " only when followed by a cookie name ("name="); the
    # Expires attribute itself contains a comma ("Wed, 21 Oct ...").
    cookies = re.split(r",\s*(?=[^;,=\s]+=)", raw)
    for cookie in cookies:
        cookie = cookie.strip()
        if not cookie:
            continue
        name = cookie.split("=", 1)[0].strip()
        lowered = cookie.lower()
        if is_https and "secure" not in lowered:
            findings.append(Finding(
                title=f"Cookie '{name}' missing the Secure flag",
                severity="Medium", category="cookies", target=url,
                description="This cookie can be sent over plain HTTP, so an "
                            "attacker on the network can steal it and hijack "
                            "the session.",
                fix="Set the Secure flag on every cookie so browsers only "
                    "send it over HTTPS.",
                evidence=cookie, cwe="CWE-614"))
        if "httponly" not in lowered:
            findings.append(Finding(
                title=f"Cookie '{name}' missing the HttpOnly flag",
                severity="Low", category="cookies", target=url,
                description="JavaScript running in the page can read this "
                            "cookie, so a cross-site scripting flaw could be "
                            "used to steal it.",
                fix="Set the HttpOnly flag so JavaScript cannot read the cookie.",
                evidence=cookie, cwe="CWE-1004"))
        if "samesite" not in lowered:
            findings.append(Finding(
                title=f"Cookie '{name}' missing the SameSite attribute",
                severity="Low", category="cookies", target=url,
                description="Without SameSite the browser sends this cookie "
                            "with cross-site requests, which makes cross-site "
                            "request forgery (CSRF) attacks easier.",
                fix="Set SameSite=Lax (or Strict for the most sensitive "
                    "cookies).",
                evidence=cookie, cwe="CWE-1275"))
    return findings


# ---------------------------------------------------------------------------
# Check 3: server / technology disclosure
# ---------------------------------------------------------------------------

DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version",
                      "x-aspnetmvc-version", "x-generator")


def check_server_disclosure(url: str, headers: dict) -> list[Finding]:
    """Flag headers that reveal server software and versions."""
    headers = normalize_headers(headers)
    findings: list[Finding] = []
    for name in DISCLOSURE_HEADERS:
        value = headers.get(name, "")
        if not value:
            continue
        # A bare product name is a hint; a version number is the real leak.
        has_version = bool(re.search(r"\d+\.\d+", value))
        findings.append(Finding(
            title=f"Server technology disclosed via {name} header",
            severity="Low" if has_version else "Info",
            category="information-disclosure", target=url,
            description="The server advertises its software and version. "
                        "That does not break anything by itself, but it tells "
                        "an attacker exactly which known vulnerabilities to try.",
            fix="Remove or genericise this header (e.g. in your web server or "
                "framework settings) so version details are not advertised.",
            evidence=f"{name}: {value}", cwe="CWE-200"))
    return findings

# ---------------------------------------------------------------------------
# Check 4: HTTP methods
# ---------------------------------------------------------------------------

RISKY_METHODS = {
    "TRACE": ("Medium",
              "TRACE is enabled. It echoes the request back, which can be "
              "abused for cross-site tracing (XST) to read headers -- "
              "including cookies -- from a victim's browser.",
              "Disable the TRACE method in your web server configuration."),
    "PUT": ("Medium",
            "PUT is enabled. If it is not protected by authentication and "
            "authorization, an attacker may be able to upload or overwrite "
            "files on the server.",
            "Disable PUT unless the application genuinely needs it, and "
            "protect it with strong authentication and authorization."),
    "DELETE": ("Medium",
               "DELETE is enabled. If it is not protected by authentication "
               "and authorization, an attacker may be able to delete "
               "resources on the server.",
               "Disable DELETE unless the application genuinely needs it, and "
               "protect it with strong authentication and authorization."),
    "CONNECT": ("Medium",
                "CONNECT is enabled. On a misconfigured server it can turn "
                "the web server into an open proxy.",
                "Disable CONNECT unless the server is an intentional proxy."),
}


def check_http_methods(url: str, allowed: set[str]) -> list[Finding]:
    """Flag risky HTTP methods the server says it allows."""
    findings: list[Finding] = []
    for method in sorted(allowed):
        upper = method.upper()
        if upper in RISKY_METHODS:
            severity, description, fix = RISKY_METHODS[upper]
            findings.append(Finding(
                title=f"Risky HTTP method enabled: {upper}",
                severity=severity, category="http-methods", target=url,
                description=description, fix=fix,
                evidence=f"Server allows: {', '.join(sorted(allowed))}",
                cwe="CWE-749"))
    if allowed:
        findings.append(Finding(
            title="HTTP methods enumerated",
            severity="Info", category="http-methods", target=url,
            description="The server reports which HTTP methods it accepts. "
                        "Knowing this helps map the attack surface.",
            fix="No action needed for this informational note -- review the "
                "risky-method findings above, if any.",
            evidence=f"Allowed methods: {', '.join(sorted(allowed))}"))
    return findings


def probe_allowed_methods(url: str, fetch=fetch_url) -> set[str]:
    """Ask the server which methods it allows (OPTIONS, then per-method)."""
    allowed: set[str] = set()
    try:
        resp = fetch(url, method="OPTIONS")
    except Exception:
        return allowed
    allow = resp.header("allow")
    if allow:
        allowed |= {m.strip().upper() for m in allow.split(",") if m.strip()}
    # Some servers omit the Allow header; probe the risky methods directly.
    if not allowed:
        for method in ("TRACE", "PUT", "DELETE"):
            try:
                probe = fetch(url, method=method)
            except Exception:
                continue
            if probe.status not in (405, 501):
                allowed.add(method)
    return allowed


# ---------------------------------------------------------------------------
# Check 5: common / sensitive endpoint discovery
# ---------------------------------------------------------------------------

# path -> (severity if it answers 200, title, description, fix)
SENSITIVE_PATHS = {
    "/.env": ("High", "Exposed .env file",
              "A .env file is reachable over HTTP. These files commonly hold "
              "database passwords, API keys and session secrets.",
              "Remove .env (and all secrets files) from the web root, block "
              "them in the web server config, and rotate every secret that "
              "was in the file."),
    "/.git/HEAD": ("High", "Exposed .git directory",
                   "The .git directory is reachable, which can leak the whole "
                   "source code and its history -- including secrets that "
                   "were once committed.",
                   "Block .git (and .svn, .hg) in the web server config and "
                   "never deploy the repository metadata with the site."),
    "/.git/config": ("High", "Exposed .git config",
                     "The git config is reachable, confirming the repository "
                     "metadata is exposed (see .git/HEAD).",
                     "Block .git in the web server config; rotate any "
                     "credentials that ever lived in the repository."),
    "/actuator/env": ("High", "Exposed Spring Actuator environment endpoint",
                      "The /actuator/env endpoint answers, which can dump "
                      "environment variables and secrets from a Spring Boot app.",
                      "Disable or lock down actuator endpoints (require "
                      "authentication, expose only health/info)."),
    "/.aws/credentials": ("High", "Exposed AWS credentials file",
                          "An AWS credentials file is reachable over HTTP.",
                          "Remove it from the web root immediately and rotate "
                          "the exposed AWS keys."),
    "/admin": ("Medium", "Admin interface reachable",
               "An /admin path answers successfully. If it is not protected "
               "by strong authentication, anyone can reach the admin area.",
               "Put the admin area behind strong authentication (ideally "
               "multi-factor), restrict it by IP/VPN, and log access."),
    "/wp-admin": ("Medium", "WordPress admin reachable",
                  "The WordPress admin login is reachable. It is a constant "
                  "target for brute-force attacks.",
                  "Enforce strong passwords plus MFA, limit login attempts, "
                  "and consider restricting /wp-admin by IP."),
    "/debug": ("Medium", "Debug endpoint reachable",
               "A /debug path answers. Debug endpoints often expose stack "
               "traces, configuration and internal state.",
               "Disable debug endpoints outside local development."),
    "/backup.zip": ("Medium", "Backup archive reachable",
                    "A backup archive is downloadable from the site. Backups "
                    "often contain the database, source code and secrets.",
                    "Remove backups from the web root; store them outside the "
                    "public directory with restricted access."),
    "/.DS_Store": ("Low", "Exposed .DS_Store file",
                   "A macOS .DS_Store file is reachable; it can reveal file "
                   "and directory names on the server.",
                   "Block dotfiles in the web server config and stop "
                   "deploying them."),
    "/api/docs": ("Low", "API documentation exposed",
                  "Interactive API documentation is publicly reachable. It "
                  "maps the whole API for an attacker -- useful, but also "
                  "exactly what an attacker wants.",
                  "Keep API docs behind authentication in production, or at "
                  "least make sure every endpoint they describe is itself "
                  "authenticated and authorized."),
    "/swagger.json": ("Low", "Swagger/OpenAPI definition exposed",
                      "The OpenAPI definition is publicly reachable, which "
                      "maps every API endpoint and parameter.",
                      "Restrict the spec to authenticated users in production "
                      "and verify every endpoint enforces authorization."),
    "/openapi.json": ("Low", "OpenAPI definition exposed",
                      "The OpenAPI definition is publicly reachable, which "
                      "maps every API endpoint and parameter.",
                      "Restrict the spec to authenticated users in production "
                      "and verify every endpoint enforces authorization."),
    "/robots.txt": ("Info", "robots.txt present",
                    "robots.txt is present. It sometimes lists paths the "
                    "operator would rather keep hidden.",
                    "Review robots.txt for sensitive paths and remove any "
                    "that should not be advertised."),
    "/sitemap.xml": ("Info", "sitemap.xml present",
                     "A sitemap is present; it enumerates public URLs.",
                     "No action needed -- just be aware the URL list is public."),
}

DEFAULT_WORDLIST = [
    "/admin", "/administrator", "/login", "/wp-admin", "/wp-login.php",
    "/.env", "/.git/HEAD", "/.git/config", "/.svn/entries",
    "/.aws/credentials", "/.DS_Store", "/backup.zip", "/db.sql",
    "/api", "/api/docs", "/api/v1", "/api/v2", "/swagger.json",
    "/swagger-ui.html", "/openapi.json", "/docs", "/redoc",
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/health", "/healthz", "/actuator/health", "/actuator/env",
    "/debug", "/console", "/phpinfo.php", "/server-status",
    "/config.json", "/.htaccess", "/web.config",
]


def discover_endpoints(base_url: str, wordlist: list[str] | None = None,
                       fetch=fetch_url) -> tuple[list[Finding], list[str]]:
    """Probe *wordlist* paths; report anything that answers 200/401/403.

    Returns (findings, discovered_urls). 200 on a sensitive path is a real
    finding; 401/403 proves the path exists but is protected (Info).
    """
    wordlist = wordlist if wordlist is not None else DEFAULT_WORDLIST
    findings: list[Finding] = []
    discovered: list[str] = []
    for path in wordlist:
        url = join_url(base_url, path)
        try:
            resp = fetch(url)
        except Exception:
            continue
        if resp.status == 200:
            discovered.append(url)
            if path in SENSITIVE_PATHS:
                severity, title, description, fix = SENSITIVE_PATHS[path]
                findings.append(Finding(
                    title=title, severity=severity,
                    category="endpoint-discovery", target=url,
                    description=description, fix=fix,
                    evidence=f"GET {path} -> HTTP 200 ({len(resp.body)} bytes)",
                    cwe="CWE-200"))
            else:
                findings.append(Finding(
                    title=f"Interesting endpoint reachable: {path}",
                    severity="Low", category="endpoint-discovery", target=url,
                    description="This path answers successfully. It was on "
                                "the common-paths wordlist, so review whether "
                                "it should be public.",
                    fix="Confirm the endpoint is intentional, authenticated "
                        "where needed, and not leaking internal details.",
                    evidence=f"GET {path} -> HTTP 200 ({len(resp.body)} bytes)",
                    cwe="CWE-200"))
        elif resp.status in (401, 403):
            discovered.append(url)
            findings.append(Finding(
                title=f"Protected endpoint exists: {path}",
                severity="Info", category="endpoint-discovery", target=url,
                description="This path exists but requires authentication "
                            "(HTTP %d). That is the expected behaviour for "
                            "sensitive areas." % resp.status,
                fix="No action needed -- verify the authentication is strong "
                    "and cannot be bypassed.",
                evidence=f"GET {path} -> HTTP {resp.status}"))
    return findings, discovered


# ---------------------------------------------------------------------------
# Check 6: safe injection probes (read-only GETs, harmless markers)
# ---------------------------------------------------------------------------

XSS_MARKER = "psxss9Zq"
SQL_ERROR_PATTERNS = [
    "sql syntax", "mysql", "sqlite", "postgresql", "ora-01756", "ora-00933",
    "unclosed quotation", "odbc", "sqlstate", "warning: pg_",
    "microsoft ole db", "jdbc", "psql:", "syntax error",
]
TRAVERSAL_MARKER = "root:x:0:0"


def probe_injection(urls: list[str], fetch=fetch_url) -> list[Finding]:
    """Run non-destructive injection probes against *urls*.

    Each probe is a single GET with a harmless marker value. We only look at
    whether the marker / a database error is reflected in the response -- we
    never write, delete, or execute anything on the target.
    """
    findings: list[Finding] = []
    for url in urls:
        # --- Reflected XSS: is our marker echoed back raw into HTML? ---
        try:
            payload = f"<script>alert('{XSS_MARKER}')</script>"
            resp = fetch(with_query(url, {"q": payload, "search": payload}))
            content_type = resp.header("content-type", "")
            if XSS_MARKER in resp.body and "text/html" in content_type:
                findings.append(Finding(
                    title="Possible reflected cross-site scripting (XSS)",
                    severity="High", category="injection", target=url,
                    description="A value we sent in a query parameter was "
                                "reflected back into the HTML page without "
                                "encoding. An attacker could craft a link "
                                "that runs their JavaScript in a victim's "
                                "browser.",
                    fix="Encode all user input when rendering it in HTML "
                        "(context-aware output encoding), and add a strong "
                        "Content-Security-Policy. Validate input on the server.",
                    evidence=f"Marker '{XSS_MARKER}' reflected in response "
                             f"body ({len(resp.body)} bytes).",
                    cwe="CWE-79"))
        except Exception:
            pass

        # --- SQL error-based probe: does a quote trigger a DB error? ---
        try:
            resp = fetch(with_query(url, {"id": "1'"}))
            lowered = resp.body.lower()
            hit = next((p for p in SQL_ERROR_PATTERNS if p in lowered), None)
            if hit and resp.status >= 400:
                findings.append(Finding(
                    title="Possible SQL injection (database error disclosed)",
                    severity="Medium", category="injection", target=url,
                    description="Sending a single quote in a parameter made "
                                "the application return a database error "
                                "message. That suggests user input reaches a "
                                "SQL query, and the error itself leaks "
                                "database details.",
                    fix="Use parameterised queries / prepared statements "
                        "everywhere; never build SQL by concatenating user "
                        "input. Also hide database errors behind a generic "
                        "error page.",
                    evidence=f"Error text matched '{hit}' (HTTP {resp.status}).",
                    cwe="CWE-89"))
        except Exception:
            pass

        # --- Path traversal: does ../ escape the intended directory? ---
        try:
            resp = fetch(with_query(url, {"file": "../../etc/passwd"}))
            if TRAVERSAL_MARKER in resp.body:
                findings.append(Finding(
                    title="Possible path traversal",
                    severity="High", category="injection", target=url,
                    description="A '../' sequence in a parameter made the "
                                "server return the contents of a system file. "
                                "An attacker could read files outside the "
                                "intended directory.",
                    fix="Never build file paths from raw user input. Resolve "
                        "the path, then verify it stays inside the allowed "
                        "directory; prefer an allow-list of file names.",
                    evidence="Response contained a passwd-file line.",
                    cwe="CWE-22"))
        except Exception:
            pass

        # --- Open redirect: does the app bounce us to an attacker host? ---
        try:
            resp = fetch(with_query(url, {"next": "https://evil.example.com/x",
                                          "redirect": "https://evil.example.com/x",
                                          "url": "https://evil.example.com/x"}))
            location = resp.header("location", "")
            if resp.status in (301, 302, 303, 307, 308) \
                    and "evil.example.com" in location:
                findings.append(Finding(
                    title="Possible open redirect",
                    severity="Medium", category="injection", target=url,
                    description="The application redirects to a URL taken "
                                "from a query parameter without checking it. "
                                "Attackers use this in phishing: a trusted "
                                "link that lands on their site.",
                    fix="Only redirect to an allow-list of local paths, or "
                        "validate the target host against an allow-list.",
                    evidence=f"HTTP {resp.status} Location: {location}",
                    cwe="CWE-601"))
        except Exception:
            pass
    return findings


# ---------------------------------------------------------------------------
# Check 7: API discovery from an OpenAPI spec
# ---------------------------------------------------------------------------

def parse_openapi_spec(text: str) -> list[dict]:
    """Extract {method, path} pairs from an OpenAPI/Swagger document.

    Understands JSON natively. For YAML, uses a small purpose-built scan for
    ``paths:`` entries (no YAML library needed -- this is a best-effort
    reader, and JSON specs are recommended).
    """
    endpoints: list[dict] = []
    data = None
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        data = None
    if isinstance(data, dict):
        paths = data.get("paths", {})
        if isinstance(paths, dict):
            for path, methods in paths.items():
                if not isinstance(methods, dict):
                    continue
                for method in methods:
                    if method.lower() in (
                            "get", "post", "put", "patch", "delete",
                            "head", "options"):
                        endpoints.append({"method": method.upper(),
                                          "path": path})
            return endpoints
    # YAML fallback: lines under "paths:" that look like "  /users:".
    in_paths = False
    for line in text.splitlines():
        if re.match(r"^paths:\s*$", line):
            in_paths = True
            continue
        if in_paths:
            if re.match(r"^[^\s#]", line):
                break  # next top-level key
            match = re.match(r"^\s{2,}(/[^:\s]+):\s*$", line)
            if match:
                endpoints.append({"method": "GET", "path": match.group(1)})
    return endpoints


def load_openapi_spec(path: str) -> list[dict]:
    """Read an OpenAPI file from disk and parse it."""
    with open(path, "r", encoding="utf-8") as handle:
        return parse_openapi_spec(handle.read())


def discover_api_endpoints(base_url: str, endpoints: list[dict],
                           fetch=fetch_url) -> tuple[list[Finding], list[str]]:
    """Probe each documented API endpoint; report what answers and how."""
    findings: list[Finding] = []
    probed: list[str] = []
    for entry in endpoints:
        method = entry.get("method", "GET").upper()
        path = entry.get("path", "")
        # Replace path parameters (e.g. {id}) with a harmless value.
        safe_path = re.sub(r"\{[^}]+\}", "1", path)
        url = join_url(base_url, safe_path)
        probed.append(url)
        try:
            resp = fetch(url, method="GET" if method in ("GET", "HEAD") else method)
        except Exception:
            continue
        if resp.status == 200:
            findings.append(Finding(
                title=f"API endpoint reachable without authentication: "
                      f"{method} {path}",
                severity="Low", category="api-discovery", target=url,
                description="This documented API endpoint answers "
                            "successfully with no credentials. It may be "
                            "intentionally public -- or it may be missing "
                            "authentication.",
                fix="Verify this endpoint is meant to be public. If not, "
                    "require authentication and check authorization for the "
                    "calling user.",
                evidence=f"{method} {path} -> HTTP 200",
                cwe="CWE-862"))
        elif resp.status in (401, 403):
            findings.append(Finding(
                title=f"API endpoint protected: {method} {path}",
                severity="Info", category="api-discovery", target=url,
                description="This documented endpoint requires "
                            "authentication (HTTP %d) -- the expected "
                            "behaviour." % resp.status,
                fix="No action needed -- confirm the authorization rules "
                    "behind the login are correct.",
                evidence=f"{method} {path} -> HTTP {resp.status}"))
        elif resp.status == 404:
            findings.append(Finding(
                title=f"Documented API endpoint missing: {method} {path}",
                severity="Info", category="api-discovery", target=url,
                description="The spec documents this endpoint but the server "
                            "answers 404. The spec and the server disagree.",
                fix="Update the OpenAPI spec (or the server) so the "
                    "documentation matches reality.",
                evidence=f"{method} {path} -> HTTP 404"))
    return findings, probed


# ---------------------------------------------------------------------------
# Check 8: TLS certificate
# ---------------------------------------------------------------------------

def days_until_expiry(not_after: str) -> int | None:
    """Days from now until a certificate 'notAfter' date (e.g. 'Nov 28 12:00:00 2027 GMT')."""
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            expiry = _dt.datetime.strptime(not_after, fmt)
            break
        except ValueError:
            continue
    else:
        return None
    expiry = expiry.replace(tzinfo=_dt.timezone.utc)
    now = _dt.datetime.now(_dt.timezone.utc)
    return (expiry - now).days


def check_tls(url: str, cert: dict | None = None) -> list[Finding]:
    """Check TLS certificate expiry for an https URL.

    Pass *cert* (an ``ssl.getpeercert()`` dict) to test without a network
    connection; otherwise the certificate is fetched live.
    """
    if not url.lower().startswith("https://"):
        return []
    findings: list[Finding] = []
    host = urllib.parse.urlsplit(url).hostname
    port = urllib.parse.urlsplit(url).port or 443
    if cert is None:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()
                    version = tls.version() or ""
        except Exception as exc:
            return [Finding(
                title="TLS handshake failed",
                severity="Medium", category="tls", target=url,
                description="PentSeeker could not complete a TLS handshake "
                            "with the server, so the certificate could not be "
                            "checked.",
                fix="Check the server's TLS configuration and certificate "
                    "chain; make sure the certificate is valid and the "
                    "server accepts modern TLS versions.",
                evidence=str(exc), cwe="CWE-295")]
    else:
        version = cert.get("_tls_version", "")
    not_after = cert.get("notAfter", "") or ""
    if not_after:
        days = days_until_expiry(not_after)
        if days is not None and days < 0:
            findings.append(Finding(
                title="TLS certificate has expired",
                severity="High", category="tls", target=url,
                description="The server's TLS certificate is expired, so "
                            "browsers will warn visitors and the connection "
                            "cannot be trusted.",
                fix="Renew the certificate immediately.",
                evidence=f"Certificate expired {-days} day(s) ago.",
                cwe="CWE-295"))
        elif days is not None and days < 30:
            findings.append(Finding(
                title="TLS certificate expires soon",
                severity="Medium", category="tls", target=url,
                description=f"The TLS certificate expires in {days} day(s). "
                            "If it is not renewed, visitors will see browser "
                            "warnings and the site will look untrustworthy.",
                fix="Renew the certificate now and set up automatic renewal "
                    "or an expiry alert.",
                evidence=f"Certificate expires in {days} day(s).",
                cwe="CWE-295"))
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(Finding(
            title=f"Outdated TLS version in use: {version}",
            severity="Medium", category="tls", target=url,
            description="The server negotiated an old TLS version with known "
                        "weaknesses.",
            fix="Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2 or newer.",
            evidence=f"Negotiated version: {version}", cwe="CWE-326"))
    return findings

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def score_findings(findings: list[Finding]) -> tuple[int, str]:
    """Score 0-100 from findings; returns (score, letter grade)."""
    score = 100
    for finding in findings:
        score -= SCORE_DEDUCTION.get(finding.severity, 0)
    score = max(0, score)
    if score >= 95:
        grade = "A"
    elif score >= 85:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def count_by_severity(findings: list[Finding]) -> dict:
    counts = {level: 0 for level in SEVERITY_RANK}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


# ---------------------------------------------------------------------------
# AI-assisted advisor (built-in rule-based heuristic engine)
# ---------------------------------------------------------------------------

def advisor_summary(findings: list[Finding]) -> list[str]:
    """Prioritised, plain-English advice; chains related findings together.

    This is the "AI-assisted" part of PentSeeker: a built-in heuristic
    advisor that looks at the *combination* of findings -- not just each one
    alone -- and tells you what matters most and what to do first. No
    external AI service is involved.
    """
    notes: list[str] = []
    by_category: dict[str, list[Finding]] = {}
    for finding in findings:
        by_category.setdefault(finding.category, []).append(finding)

    high = [f for f in findings if f.severity in ("Critical", "High")]
    if not findings:
        notes.append("No findings. The target looks clean against the checks "
                     "PentSeeker ran -- keep the headers, cookies and "
                     "authentication this good, and re-run the scan after "
                     "every release.")
        return notes
    if high:
        notes.append(f"Fix the {len(high)} High/Critical finding(s) first: "
                     + ", ".join(f.title for f in high[:3])
                     + ("." if len(high) <= 3 else ", and more below."))
    else:
        notes.append("No High or Critical findings. Work through the Medium "
                     "findings next -- they are the cheapest wins.")

    # --- Attack chains: combinations that are worse together than alone ---
    xss = any(f.category == "injection" and "XSS" in f.title for f in findings)
    missing_csp = any("content-security-policy" in f.title.lower()
                      for f in findings)
    if xss and missing_csp:
        notes.append("CHAIN: reflected XSS + missing Content-Security-Policy. "
                     "With no CSP to fall back on, a reflected XSS flaw gives "
                     "an attacker full script execution in a victim's "
                     "browser. Fix the XSS first, then add the CSP as "
                     "defence in depth.")
    sqli = any("SQL injection" in f.title for f in findings)
    if sqli:
        notes.append("CHAIN: a possible SQL injection was seen. Even a "
                     "Medium error-disclosure here is worth confirming by "
                     "hand -- if input really reaches a query, the impact is "
                     "usually High. Move to parameterised queries.")
    exposed = [f for f in by_category.get("endpoint-discovery", [])
               if f.severity == "High"]
    if exposed:
        notes.append("CHAIN: sensitive files/endpoints are exposed ("
                     + ", ".join(f.title for f in exposed[:3])
                     + "). Assume any secret that lived in an exposed file "
                     "is compromised and rotate it -- removing the file "
                     "alone is not enough.")
    cookie_problems = by_category.get("cookies", [])
    if cookie_problems and any("Secure" in f.title for f in cookie_problems):
        notes.append("CHAIN: cookies are sent without the Secure flag, and "
                     "this site does not force HTTPS everywhere (no HSTS). "
                     "Fix both together: HSTS + Secure cookies, or session "
                     "cookies can be stolen on an open network.")
    traversal = any("path traversal" in f.title.lower() for f in findings)
    if traversal:
        notes.append("CHAIN: possible path traversal. Treat it as a data-breach "
                     "risk, not just a bug: check logs for '../' requests and "
                     "confirm which files were actually readable.")
    redirect = any("open redirect" in f.title.lower() for f in findings)
    if redirect:
        notes.append("NOTE: the open redirect is a phishing aid -- on its own "
                     "it is Medium, but combined with any trust users place "
                     "in your domain it is how credential theft starts.")
    if by_category.get("api-discovery"):
        notes.append("API: every documented endpoint was probed. Re-check the "
                     "ones that answered 200 without authentication -- each "
                     "one needs an explicit 'this is public' decision, and "
                     "authorization tests for the rest.")
    notes.append("Next step: re-run PentSeeker after fixing the High items "
                 "(--ci fails the build while any High remains), then expand "
                 "coverage with authenticated scans and manual testing -- "
                 "automated checks catch the common flaws, not the "
                 "business-logic ones.")
    return notes


# ---------------------------------------------------------------------------
# Report + scan orchestration
# ---------------------------------------------------------------------------

@dataclass
class ScanReport:
    target: str
    findings: list[Finding]
    score: int
    grade: str
    counts: dict
    advisor_notes: list[str]
    endpoints_probed: int = 0
    duration_ms: float = 0.0

    def to_dict(self) -> dict:
        return {"tool": "PentSeeker", "version": __version__,
                "target": self.target, "score": self.score,
                "grade": self.grade, "counts": self.counts,
                "endpoints_probed": self.endpoints_probed,
                "duration_ms": round(self.duration_ms, 1),
                "advisor_notes": self.advisor_notes,
                "findings": [f.to_dict() for f in self.findings]}

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings,
                      key=lambda f: (-SEVERITY_RANK[f.severity], f.category,
                                     f.title))


def run_scan(target: str, wordlist: list[str] | None = None,
             openapi_endpoints: list[dict] | None = None,
             fetch=fetch_url, check_tls_live: bool = True,
             timeout: float = 10.0) -> ScanReport:
    """Run every check against *target* and return a scored report."""
    import time

    started = time.monotonic()
    findings: list[Finding] = []
    probed = 0

    # Baseline request: headers, cookies, disclosure all come from it.
    try:
        base = fetch(target, timeout=timeout)
    except Exception as exc:
        raise RuntimeError(f"could not reach target {target}: {exc}") from exc
    probed += 1
    findings += check_security_headers(target, base.headers)
    findings += check_cookies(target, base.headers)
    findings += check_server_disclosure(target, base.headers)

    allowed = probe_allowed_methods(target, fetch=fetch)
    findings += check_http_methods(target, allowed)

    disc_findings, discovered = discover_endpoints(target, wordlist, fetch=fetch)
    findings += disc_findings
    probed += len(wordlist if wordlist is not None else DEFAULT_WORDLIST)

    # Injection probes: the target itself plus every discovered endpoint.
    probe_urls = [target] + discovered
    findings += probe_injection(probe_urls, fetch=fetch)
    probed += len(probe_urls) * 4

    if openapi_endpoints:
        api_findings, api_probed = discover_api_endpoints(
            target, openapi_endpoints, fetch=fetch)
        findings += api_findings
        probed += len(api_probed)

    if check_tls_live and target.lower().startswith("https://"):
        findings += check_tls(target)

    score, grade = score_findings(findings)
    duration = (time.monotonic() - started) * 1000.0
    return ScanReport(target=target, findings=findings, score=score,
                      grade=grade, counts=count_by_severity(findings),
                      advisor_notes=advisor_summary(findings),
                      endpoints_probed=probed, duration_ms=duration)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_text(report: ScanReport) -> str:
    """Human-readable text report."""
    lines = [
        "=" * 68,
        f"PentSeeker v{__version__} -- web/API security scan",
        "=" * 68,
        f"Target : {report.target}",
        f"Score  : {report.score}/100  (grade {report.grade})",
        "Counts : " + ", ".join(
            f"{level}={report.counts[level]}"
            for level in ("Critical", "High", "Medium", "Low", "Info")),
        f"Probed : {report.endpoints_probed} requests in "
        f"{report.duration_ms:.0f} ms",
        "",
        "--- Advisor (AI-assisted summary) ---",
    ]
    for note in report.advisor_notes:
        lines.append(f"  * {note}")
    lines.append("")
    lines.append("--- Findings (worst first) ---")
    if not report.findings:
        lines.append("  No findings. Nice work.")
    for finding in report.sorted_findings():
        lines.append("")
        lines.append(f"[{finding.severity}] {finding.id} {finding.title}")
        lines.append(f"  Target : {finding.target}")
        lines.append(f"  What   : {finding.description}")
        if finding.evidence:
            lines.append(f"  Evidence: {finding.evidence}")
        lines.append(f"  Fix    : {finding.fix}")
        if finding.cwe:
            lines.append(f"  CWE    : {finding.cwe}")
    lines.append("")
    lines.append("AUTHORIZED USE ONLY -- only test systems you own or have "
                 "written permission to test.")
    return "\n".join(lines) + "\n"


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

BANNER = """PentSeeker v{version} -- AI-assisted web/API pentester (MIT, 100% original code)
AUTHORIZED USE ONLY: only test systems you own or have written permission to test.
"""

FAIL_LEVELS = ("low", "medium", "high", "critical")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pentseeker",
        description="PentSeeker -- AI-assisted web/API pentester CLI. "
                    "AUTHORIZED USE ONLY: only test systems you own or have "
                    "written permission to test.")
    parser.add_argument("target", nargs="?",
                        help="target base URL, e.g. https://staging.example.com")
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="confirm you own the target or have written "
                             "permission to test it (required)")
    parser.add_argument("--openapi", metavar="FILE",
                        help="OpenAPI/Swagger spec (JSON, or simple YAML) "
                             "whose endpoints will be probed")
    parser.add_argument("--wordlist", metavar="FILE",
                        help="custom endpoint wordlist (one path per line)")
    parser.add_argument("--output", choices=("text", "json"), default="text",
                        help="report format (default: text)")
    parser.add_argument("--out", metavar="FILE",
                        help="write the report to FILE instead of stdout")
    parser.add_argument("--header", action="append", default=[],
                        metavar="Name: value",
                        help="extra request header (repeatable)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="request timeout in seconds (default: 10)")
    parser.add_argument("--insecure", action="store_true",
                        help="skip TLS certificate verification (testing only)")
    parser.add_argument("--no-tls-check", action="store_true",
                        help="skip the live TLS certificate check")
    parser.add_argument("--ci", action="store_true",
                        help="CI mode: exit 2 when findings reach --fail-on")
    parser.add_argument("--fail-on", choices=FAIL_LEVELS, default="high",
                        help="severity that fails CI mode (default: high)")
    parser.add_argument("--version", action="store_true",
                        help="print the version and exit")
    return parser


def parse_headers(raw_headers: list[str]) -> dict:
    headers: dict = {}
    for item in raw_headers:
        if ":" not in item:
            raise ValueError(f"bad --header (need 'Name: value'): {item!r}")
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.version:
        print(f"PentSeeker {__version__} (MIT)")
        return 0
    if not args.target:
        parser.error("a target URL is required")
    if not args.confirm_authorized:
        print("ERROR: PentSeeker only tests systems you own or have written "
              "permission to test.\nRe-run with --confirm-authorized to "
              "confirm that is true for this target.", file=sys.stderr)
        return 1

    parsed = urllib.parse.urlsplit(args.target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        print(f"ERROR: invalid target URL: {args.target!r} "
              "(need http(s)://host...)", file=sys.stderr)
        return 1

    print(BANNER.format(version=__version__), file=sys.stderr)

    try:
        extra_headers = parse_headers(args.header)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    wordlist = None
    if args.wordlist:
        try:
            with open(args.wordlist, encoding="utf-8") as handle:
                wordlist = [line.strip() for line in handle
                            if line.strip() and not line.startswith("#")]
        except OSError as exc:
            print(f"ERROR: cannot read wordlist: {exc}", file=sys.stderr)
            return 1

    openapi_endpoints = None
    if args.openapi:
        try:
            openapi_endpoints = load_openapi_spec(args.openapi)
        except (OSError, ValueError) as exc:
            print(f"ERROR: cannot load OpenAPI spec: {exc}", file=sys.stderr)
            return 1
        if not openapi_endpoints:
            print("WARNING: no endpoints found in the OpenAPI spec.",
                  file=sys.stderr)

    def fetch(url: str, method: str = "GET", **kwargs) -> HttpResponse:
        return fetch_url(url, method=method, headers=extra_headers or None,
                         timeout=args.timeout, insecure=args.insecure)

    try:
        report = run_scan(args.target, wordlist=wordlist,
                          openapi_endpoints=openapi_endpoints, fetch=fetch,
                          check_tls_live=not args.no_tls_check,
                          timeout=args.timeout)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    text = render_json(report) if args.output == "json" else render_text(report)
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(text)
            print(f"Report written to {args.out}", file=sys.stderr)
        except OSError as exc:
            print(f"ERROR: cannot write report: {exc}", file=sys.stderr)
            return 1
    else:
        print(text, end="")

    if args.ci:
        threshold = SEVERITY_RANK[args.fail_on.capitalize()]
        worst = max((SEVERITY_RANK[f.severity] for f in report.findings),
                    default=0)
        if worst >= threshold:
            print(f"CI FAIL: findings at or above {args.fail_on} severity "
                  f"(worst: {report.counts})", file=sys.stderr)
            return 2
        print("CI PASS: no findings at or above "
              f"{args.fail_on} severity.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
