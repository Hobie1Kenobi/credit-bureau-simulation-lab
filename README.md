# Credit-Bureau Simulation Lab

Local-only synthetic credit-bureau API and web portal for DevSecOps security verification and load testing with **Nmap**, **OWASP ZAP**, **Schemathesis**, **Nuclei**, and **k6**.

Every consumer, SSN, address, phone number, tradeline, inquiry, and dispute in this lab is fake. SSNs use the reserved invalid `900-xx-xxxx` range, emails use `example.test`, and phone numbers use `555-01xx`.

## Local-only safety notice

This stack is a training lab, not a production bureau.

- Docker Compose and Terraform publish ports on **`127.0.0.1` only**.
- Scan scripts refuse non-localhost targets.
- `LAB_MODE=baseline` intentionally omits common hardening controls so scanners can produce educational findings.
- Lab CA, server, client, and RSA signing keys are generated into gitignored `certs/` and are never committed.
- Do not deploy this lab to a public network, and do not load real consumer data.

## Architecture

```
Browser / k6 / ZAP / Nmap / Nuclei / Schemathesis
        │
        ▼
127.0.0.1:8080  WAF (ModSecurity + OWASP CRS)  ──►  portal nginx  ──proxy /api──►  api:8000
127.0.0.1:8443  WAF mTLS B2B listener          ──►  api:8000
127.0.0.1:8000  FastAPI credit-bureau API + OpenAPI + JWKS
127.0.0.1:5432  PostgreSQL (baseline only; unpublished in the hardened overlay)
```

Compose splits the stack into `edge-net` (WAF, portal, API) and `data-net` (`internal: true`, API and Postgres).

| Component | Role |
| --- | --- |
| `waf/` | OWASP ModSecurity CRS reverse proxy for the portal on `8080` and the mTLS B2B listener on `8443` |
| `api/` | FastAPI service: auth, RS256 JWKS, OAuth2 client credentials, synthetic credit files, scoring, disputes, OpenAPI |
| `portal/` | Static web UI for demo login, reports, score factors, disputes, and lab status |
| PostgreSQL | Persistent synthetic dataset on the isolated data network |
| `scripts/gen-certs.sh` | Ephemeral lab CA, localhost server cert, `furnisher.lab.local` client cert, and RS256 JWT keys |
| `scripts/seed.sh` | Idempotent seeder for 220+ synthetic consumers |
| `scans/` | Local Nmap, ZAP, Schemathesis, Nuclei, k6, `security-verify.py`, and `run-all.sh` |
| `infra/` | Terraform + Docker provider for the original local topology |

### Domain model

- **Consumers** with synthetic identity data and a credit tier (`excellent`, `good`, `fair`, `poor`, `thin`)
- **Tradelines**: credit cards, auto loans, mortgages, student loans, collections
- **Payment history** by month
- **Hard and soft inquiries**
- **Deterministic 300-850 score** (`LAB-SCORE-1.0`) with factor breakdowns:
  - payment history 35%
  - utilization 30%
  - credit age 15%
  - credit mix 10%
  - new credit 10%
- **Disputes** submitted by consumers and reviewed by bureau admins

### Roles

| Role | Access |
| --- | --- |
| `consumer` | Own report, score, and disputes. In `baseline` mode, report lookups are not ownership-checked. |
| `lender` | Search consumers, pull reports (creates a hard inquiry), furnish tradelines |
| `admin` | Lab stats, seed endpoint in hardened mode, dispute review, consumer export, and security audit logs |
| B2B partners | OAuth2 client-credentials tokens with `bureau:read`, `tradelines:write`, and `disputes:resolve` |

OpenAPI is always available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs). JWKS is published at [http://127.0.0.1:8000/.well-known/jwks.json](http://127.0.0.1:8000/.well-known/jwks.json).

## Quickstart

```bash
cp .env.example .env
./scripts/gen-certs.sh
docker compose up --build
```

In a second terminal:

```bash
./scripts/seed.sh
```

Then open:

- Portal through the WAF: [http://127.0.0.1:8080](http://127.0.0.1:8080)
- API docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- B2B mTLS listener: `https://127.0.0.1:8443`
- Lab status: [http://127.0.0.1:8000/api/v1/lab/status](http://127.0.0.1:8000/api/v1/lab/status)

Switch hardening mode with the Compose overlay:

```bash
LAB_MODE=hardened docker compose -f docker-compose.yml -f docker-compose.hardened.yml up --build
```

The overlay unpublishes Postgres, turns the WAF rule engine `On`, requires mTLS on `8443`, and applies non-root users, `cap_drop: [ALL]`, `no-new-privileges`, and read-only filesystems where the images allow it.

## Demo accounts

| Role | Username | Password |
| --- | --- | --- |
| Consumer | `consumer.demo` | `ConsumerDemo!2026` |
| Consumer (second file, IDOR demo) | `consumer.alt` | `ConsumerAlt!2026` |
| Lender | `lender.demo` | `LenderDemo!2026` |
| Admin | `admin.demo` | `AdminDemo!2026` |

`consumer.demo` is linked to `SYN-000001` (Avery Sample). `consumer.alt` is linked to `SYN-000002` (Jordan Placeholder).

### B2B OAuth2 clients

| Client ID | Secret | Scopes |
| --- | --- | --- |
| `furnisher.partner` | `FurnisherPartner!2026` | `bureau:read`, `tradelines:write` |
| `resolver.partner` | `ResolverPartner!2026` | `bureau:read`, `disputes:resolve` |
| `reader.partner` | `ReaderPartner!2026` | `bureau:read` |

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/oauth/token \
  -d grant_type=client_credentials \
  -d client_id=furnisher.partner \
  -d client_secret='FurnisherPartner!2026'
```

Hardened B2B calls also need the lab client certificate:

```bash
curl -sS --cacert certs/ca.crt --cert certs/client.crt --key certs/client.key \
  -H "Authorization: Bearer ${TOKEN}" \
  https://127.0.0.1:8443/api/v1/b2b/consumers/1
```

## LAB_MODE comparison

Default mode is `baseline`. Set `LAB_MODE=hardened` and use `docker-compose.hardened.yml` to enable remediations, then re-run the scan battery.

| Control | `baseline` | `hardened` |
| --- | --- | --- |
| Object-level ownership on `/api/v1/reports/{id}`, `/scores/{id}`, `/consumers/{id}` | Any authenticated consumer can read another consumer's file | Consumers may only read their own file; lenders and admins retain bureau access |
| Dispute writes for another consumer | Allowed if the caller is authenticated | Consumers may only dispute their own file |
| Security headers (`X-Content-Type-Options`, `X-Frame-Options`, CSP, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Resource-Policy`) | Omitted on the API and portal | Set on API responses and portal nginx responses, and preserved through the WAF |
| Session cookie `lab_session` | Issued without `HttpOnly` | `HttpOnly` and `SameSite=Strict` |
| Rate limiting | None | Login and API requests limited per client IP |
| Login error messages | Distinguishes unknown username vs incorrect password | Generic `Invalid credentials` |
| Unhandled errors | Returns exception text and traceback | Returns generic `Internal server error` |
| `/debug/config` | Exposes lab mode, database URL, and JWT secret | Returns 404 |
| `POST /api/v1/admin/seed` | Callable without authentication | Requires an admin bearer token |
| CORS | `allow_origins=*` | Restricted to the local portal origins |
| Server banner | Framework default | Removed from responses |
| Function-level authorization on furnishing, dispute resolution, exports, and audit logs | Any authenticated caller can invoke privileged functions | Lender/admin (or admin-only) role checks are enforced |
| Consumer/dispute property writes and response fields | Extra fields such as `credit_tier` are accepted; internal notes and risk flags are returned | Allowlisted Pydantic input schemas and projected response DTOs |
| Consumer and tradeline listing | Unpaged or high `limit` queries are accepted | Default page size 25, max page size 50, plus per-IP and per-actor rate limits |
| Furnisher webhook registration | Host/IP checks are skipped; dry-run never fetches the URL | `https` allowlist; loopback, link-local, private, and metadata targets are blocked |
| JWT lifetime and logout | 8-hour tokens; logout clears the cookie only | HS256 pinning for user tokens, 15-minute TTL, `POST /api/v1/auth/logout` revokes the token `jti` |
| Security audit log | Events are still recorded | Admin-only `/api/v1/admin/audit-logs` plus the portal Security Audit Log view |
| WAF (`MODSEC_RULE_ENGINE`) | `DetectionOnly` logs SQLi, XSS, path traversal, and scanner probes | `On` blocks those probes with HTTP 403 while legitimate portal and JSON API calls succeed |
| B2B OAuth2 scopes and mTLS | B2B furnisher endpoints work without mTLS or strict scope checks | B2B calls require a scoped RS256 token and a verified `furnisher.lab.local` client certificate |
| Spoofed client-cert headers | Accepted or ignored | Direct `8080`/`8000` requests that inject `X-Client-Cert-*` are stripped or rejected |
| Postgres host port | Published on `127.0.0.1:5432` | Unpublished by `docker-compose.hardened.yml` |

Educational baseline checks:

1. Sign in as `consumer.demo` and request `/api/v1/reports/2`. Baseline returns Jordan Placeholder's file; hardened returns 403.
2. Run ZAP against the portal and API, then repeat in hardened mode and compare missing-header findings.
3. Hit `/debug/config` in baseline, then confirm it disappears in hardened mode.
4. Send a SQLi probe through `http://127.0.0.1:8080` and compare DetectionOnly vs blocking.
5. Call `/api/v1/b2b/consumers/1` on `8000` and `8443` in both modes.

## OWASP API Top 10 Lab Guide

All records remain synthetic. Scan and verification scripts refuse non-localhost targets. `LAB_MODE=baseline` keeps the weaker behavior so a finding is visible; `LAB_MODE=hardened` applies the matching control.

| Control | Business impact in this lab | Hardened fix |
| --- | --- | --- |
| API1 Broken Object Level Authorization | A consumer token can read another synthetic credit file | Ownership checks on reports, scores, and consumer records |
| API2 Broken Authentication | Stolen bearer tokens stay valid after logout and last 8 hours | HS256 pinning, 15-minute TTL, server-side `jti` denylist on logout |
| API3 Broken Object Property Level Authorization | Callers can overwrite `credit_tier` and read internal bureau notes | Allowlisted update schemas and projected response DTOs |
| API4 Unrestricted Resource Consumption | Unpaged consumer/tradeline queries can dump the synthetic dataset | Pagination caps plus per-IP and per-actor rate limits |
| API5 Broken Function Level Authorization | A consumer can furnish tradelines, resolve disputes, export files, or read audit logs | Role checks on privileged bureau functions |
| API6 Unrestricted Access to Sensitive Business Flows | Dispute intake can be submitted in a tight loop | Authenticated intake behind hardened rate limits |
| API7 Server Side Request Forgery | Webhook registration accepts metadata, loopback, and private URLs | `https` allowlist and blocked local/metadata ranges; dry-run never fetches |
| API8 Security Misconfiguration | Debug config, missing headers, verbose errors | Headers, hidden debug route, generic errors |
| API9 Improper Inventory Management | `/debug/config` is an undocumented sensitive surface | Debug inventory removed; OpenAPI remains for local scanning |
| API10 Unsafe Consumption of APIs | Webhook validation accepts `file:` and other unsafe schemes | Scheme allowlisting with no outbound webhook calls |

Compare modes with the automated scorecard:

```bash
python3 scans/security-verify.py --base-url http://127.0.0.1:8000 --waf-url http://127.0.0.1:8080
```

The runner writes Markdown and JSON to `scans/reports/`, including `security-scorecard-<mode>-latest.md`. It keeps the original API1-API10 checks and adds WAF, OAuth2/JWKS, and mTLS checks.

## Scan and load-test commands

Run these from the repository root after the stack is up and seeded. Every script refuses non-localhost targets and writes under gitignored `scans/reports/`.

### Unified battery

```bash
./scans/run-all.sh
```

This runs Nmap, `security-verify.py`, OWASP ZAP OpenAPI (`zap-api.sh`), Schemathesis, Nuclei, and k6 against `127.0.0.1`, then writes a Markdown and JSON summary.

### Nmap

```bash
./scans/nmap.sh
```

### OWASP ZAP

```bash
./scans/zap-baseline.sh
./scans/zap-api.sh
```

### Schemathesis

```bash
./scans/schemathesis.sh
```

Bounded OpenAPI property tests against `http://127.0.0.1:8000/openapi.json`.

### Nuclei

```bash
./scans/nuclei.sh
```

Uses local templates under `scans/nuclei-templates/` for headers, debug exposure, JWKS, WAF blocking, and mTLS enforcement.

### k6

```bash
K6_VUS=5 K6_DURATION=30s k6 run scans/k6-load.js
```

## Terraform

`infra/` provisions the original local Docker topology with the Docker provider. Ports stay bound to `127.0.0.1`. Use Compose for the WAF, mTLS listener, and network segmentation added in this lab.

```bash
cd infra
terraform init
terraform validate
terraform apply
```

Use Compose **or** Terraform for a given session so container names and published ports do not collide.

## Tests

```bash
cd api
python3 -m pip install -r requirements-dev.txt
ruff check app tests ../scans/security-verify.py
pytest -q
```

The suite covers the scoring engine, synthetic seeding, API workflows, OWASP API Top 10 controls, RS256 JWKS, OAuth2 scopes, mTLS header verification, spoofed-header rejection, and WAF/Compose configuration.

## Repository layout

```
api/                           FastAPI application and tests
portal/                        Web UI and nginx proxy
waf/                           ModSecurity CRS templates and lab entrypoint
scripts/gen-certs.sh           Ephemeral lab CA, mTLS certs, and RSA signing keys
scripts/seed.sh                Idempotent synthetic seeder
scans/                         Nmap, ZAP, Schemathesis, Nuclei, k6, scorecard, run-all
infra/                         Terraform Docker lab
docker-compose.yml             Local multi-service stack with WAF and split networks
docker-compose.hardened.yml    Hardened overlay: unpublished Postgres and container lockdown
```
