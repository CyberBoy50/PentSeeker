# PentSeeker

**PentSeeker** is an AI-assisted web/API pentester CLI, written in Python
(standard library only, no dependencies to install).

Point it at a web application or API you own (or have written permission to
test) and it runs a battery of safe, read-only checks — security headers,
cookie flags, server disclosure, HTTP methods, common/sensitive endpoint
discovery, API endpoint discovery from an OpenAPI spec, non-destructive
injection probes, and TLS certificate expiry — then scores every finding by
severity with a plain-English explanation and a fix, plus an AI-assisted
advisor summary that chains related findings together and tells you what to
fix first.

## ⚠️ Authorized use only

**Only test systems you own or have written permission to test.**
PentSeeker never exploits anything: its probes are read-only GET requests
with harmless markers. It never modifies, deletes, or exfiltrates data.
You must confirm authorization on every run with `--confirm-authorized`.

## Origin & license

PentSeeker is **100% original code**, written from scratch for this project.
It is **inspired by the public concept** of an AI-assisted web/API pentester,
as popularised by [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon)
— "Shannon is an AI pentester for web applications and APIs" (TypeScript,
AGPL-3.0 licensed, 52,393 stars as verified live on 2026-11-28).

**PentSeeker is NOT a copy, port, or derivative of shannon.** Shannon is
licensed under the GNU Affero General Public License v3.0 (AGPL-3.0), which
is copyleft — so no shannon code, text, or design was copied, ported, or
adapted here. Only the general concept (an AI-assisted web/API pentest CLI)
was used as inspiration, and this tool was built independently in Python
from that concept. PentSeeker is released under the **MIT License** (see
`LICENSE`).

## Installation

Requires Python 3.10+. No dependencies — standard library only.

```bash
git clone https://github.com/CyberBoy50/PentSeeker.git
cd PentSeeker
python3 pentseeker.py --version
```

## Usage

```bash
# Basic scan (text report on stdout)
python3 pentseeker.py https://staging.example.com --confirm-authorized

# JSON report, saved to a file
python3 pentseeker.py https://staging.example.com --confirm-authorized \
    --output json --out report.json

# Probe the endpoints documented in an OpenAPI spec
python3 pentseeker.py https://api.example.com --confirm-authorized \
    --openapi openapi.json

# Custom endpoint wordlist + an auth header
python3 pentseeker.py https://staging.example.com --confirm-authorized \
    --wordlist my-paths.txt --header "Authorization: Bearer TOKEN"

# CI mode: exit code 2 when a High (or worse) finding is present
python3 pentseeker.py https://staging.example.com --confirm-authorized --ci
python3 pentseeker.py https://staging.example.com --confirm-authorized \
    --ci --fail-on medium
```

Exit codes: `0` clean (or findings below the CI threshold), `1` usage/target
error, `2` CI gate failed.

## What it checks

| Check | What it finds |
|---|---|
| Security headers | Missing/weak CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Cookies | Missing `Secure`, `HttpOnly`, `SameSite` flags |
| Server disclosure | `Server` / `X-Powered-By` version leaks |
| HTTP methods | Risky methods enabled (TRACE, PUT, DELETE, CONNECT) |
| Endpoint discovery | Sensitive paths from a built-in wordlist (`.env`, `.git/HEAD`, `/admin`, `/actuator/env`, backups, …) |
| Injection probes | Reflected XSS, SQL-error disclosure, path traversal, open redirect — read-only GET probes with harmless markers |
| API discovery | Probes every endpoint in an OpenAPI/Swagger spec (JSON, or simple YAML); flags unauthenticated 200s |
| TLS | Certificate expiry (< 30 days) and outdated TLS versions |

## Scoring & the AI-assisted advisor

Every finding has a severity (Critical / High / Medium / Low / Info), a
plain-English explanation, and a fix. The overall score starts at 100 and
loses 40 / 25 / 10 / 4 points per Critical / High / Medium / Low finding
(grade A–F).

The **advisor** is a built-in, rule-based heuristic engine — no external AI
service or API key is needed. It looks at *combinations* of findings, not
just each one alone: e.g. reflected XSS **plus** a missing
Content-Security-Policy is flagged as a chain (no CSP fallback means the XSS
gives full script execution), exposed `.env`/`.git` files trigger a
"rotate the secrets" warning, and missing `Secure` cookies plus missing
HSTS are reported together.

## Example output (against the local test server)

```
PentSeeker v1.0.0 -- web/API security scan
Target : http://127.0.0.1:PORT
Score  : 0/100  (grade F)
Counts : Critical=0, High=4, Medium=8, Low=3, Info=2

--- Advisor (AI-assisted summary) ---
  * Fix the 4 High/Critical finding(s) first: Exposed .env file, ...
  * CHAIN: reflected XSS + missing Content-Security-Policy. ...
```

## Running the tests

```bash
python3 -m unittest test_pentseeker -v
```

88 tests, all passing. The suite spins up a local HTTP server with
deliberately vulnerable routes (`/`, `/.env`, `/.git/HEAD`, …) and one
deliberately clean route (`/secure`), so both positive and negative cases
are exercised without touching the network.

## Project layout

```
pentseeker.py          the CLI (stdlib only)
test_pentseeker.py     88-test suite (unittest, local test server)
README.md              this file
LICENSE                MIT
fixtures/
  sample-openapi.json  demo OpenAPI spec for --openapi
  custom-wordlist.txt  example custom endpoint wordlist
```

## Limitations

- Probes are intentionally non-destructive and read-only: PentSeeker finds
  the *common* flaws, not business-logic vulnerabilities. It is not a
  replacement for a human pentester.
- The OpenAPI reader understands JSON fully; YAML support is a best-effort
  scan for `paths:` entries (use JSON specs for full coverage).
- TLS checks need a live handshake; use `--no-tls-check` to skip them.
- No authenticated crawling: pass cookies/tokens with `--header` if you
  need to scan behind a login.
