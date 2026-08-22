# 🦅 Apollo

**Safe. Honest. Powerful web security testing.**
**آپولو — ابزار حقیقت و نور**

- **Author:** Hesam Jamali
- **Version:** 1.0.0
- **License:** Apache-2.0
- **Requires:** Python ≥ 3.10

Apollo is a ground-up rebuild of the "Shahin-E-Babol" scanner. Every defect class found in the
original audit was either fixed structurally or removed by design.

---

## Why Apollo is different

| Principle | How it is enforced |
|---|---|
| **Scope safety** | Every HTTP request passes `Scope.enforce()` inside the HTTP client. Out-of-scope requests raise `ScopeViolation` — they are *impossible*, not merely discouraged. Cloud metadata hosts are blocked as direct targets. |
| **Consent** | Active tests, auth tests, data extraction and metadata probes require explicit consent (interactive prompt with typed phrase, or CLI flags). There is no bypass parameter. |
| **No destructive capability** | Anti-forensics, persistence implants, fork bombs, disk wipes: **removed from the codebase entirely** — not gated, gone. |
| **Honest detection** | Baseline-diff oracles (status/normalized-length/latency deltas + high-precision vendor signatures). A finding needs a measured difference; unverified heuristics are labeled `verified=false`. |
| **No fake data** | Simulated results, placeholder users and fabricated "success" strings were deleted. An honest zero is a valid result. |
| **Operator safety** | No `eval` on target data, no `shell=True`, all file writes through a traversal-proof `SafeWriter`, TLS verification on by default, reports autoescaped and CDN-free. |

## Install

```bash
pip install -e ".[api,tui,dev]"     # from source
# or
docker build -t apollo .
```

## Quick start

```bash
apollo scan https://app.example.com                      # interactive consent prompts
apollo scan https://app.example.com --ci                 # passive checks only (CI-safe)
apollo scan https://app.example.com \
    --allow-active-tests --allow-auth-tests \
    --creds "admin:s3cret"                               # credential-reuse check
apollo crawl https://app.example.com                     # surface discovery only
apollo modules                                           # list modules & requirements
apollo doctor                                            # environment self-check
```

**Exit codes:** `0` clean · `1` medium findings · `2` high/critical · `3` runtime error · `4` usage error.
Perfect for CI gating.

## Modules

| Module | Tags | Requires consent | Notes |
|---|---|---|---|
| recon | passive, ci | no | Server banners, WAF w/ confidence (no default-to-MySQL) |
| headers | passive, ci | no | Security headers, per-cookie flags, CORS probe |
| tls | passive, ci | no | Protocol version, cert expiry |
| sensitive_files | active, ci | no* | Signature-verified exposure (.env, .git, backups…) |
| open_redirect | active | active_tests | Strict Location-host comparison |
| cmdi | active | active_tests | Marker echo + honest timing fallback (benign probes only) |
| lfi | active | active_tests | Content-signature verified traversal / PHP filter |
| ssrf | active | active_tests (+metadata_probes for cloud) | Local-callback proof, no third parties |
| xss | active | active_tests | Unique-marker reflection-context analysis |
| sqli | active | active_tests (+data_extraction) | Error/boolean/time oracles vs measured baseline |
| credential_reuse | auth | auth_tests | One attempt per pair; double-signal verification |

\* sends read-only GETs to common config paths.

## Outputs (`apollo_results/<host>/`)

- `report.html` — self-contained dashboard (autoescaped; no external scripts)
- `findings.json` — machine-readable evidence bundle (`--encrypt-passphrase` → Fernet+PBKDF2HMAC encrypted)
- `findings.sarif` — GitHub/GitLab code-scanning integration

Every finding carries: severity, confidence, `verified` flag, raw request/response evidence,
remediation, CWE, and (when verified) a generated PoC (curl + python-httpx).

## REST API

```bash
pip install 'apollo-pentest[api]'
apollo serve --port 8400
curl -X POST localhost:8400/api/scans -H 'content-type: application/json' \
  -d '{"target":"https://app.example.com","ci":true}'
```

API scans are always non-interactive: capabilities must be granted explicitly per request.

## Ethics & authorization

Apollo ships **no** anti-forensic, destructive or persistence functionality by design and refuses
out-of-scope traffic at the socket layer. Use it only against systems you own or are explicitly
authorized to test. The authors accept no liability for misuse.

## Roadmap

Distributed scanning bus · WebSocket module (modern API) · ML-assisted WAF fingerprinting ·
JWT/auth checks · auto-PoC hardening from live responses.
