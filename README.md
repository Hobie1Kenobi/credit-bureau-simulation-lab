# Credit-Bureau Simulation Lab

Local-only synthetic credit-bureau API and web portal for DevSecOps security verification and load testing with **Nmap**, **OWASP ZAP**, and **k6**.

Every consumer, SSN, address, phone number, tradeline, inquiry, and dispute in this lab is fake. SSNs use the reserved invalid `900-xx-xxxx` range, emails use `example.test`, and phone numbers use `555-01xx`.

## Local-only safety notice

This stack is a training lab, not a production bureau.

- Docker Compose and Terraform publish ports on **`127.0.0.1` only**.
- Scan scripts refuse non-localhost targets.
- `LAB_MODE=baseline` intentionally omits common hardening controls so scanners can produce educational findings.
- Do not deploy this lab to a public network, and do not load real consumer data.

## Architecture

```
Browser / k6 / ZAP / Nmap
        │
        ▼
127.0.0.1:8080  portal (nginx)  ──proxy /api──►  api:8000
127.0.0.1:8000  FastAPI credit-bureau API + OpenAPI
127.0.0.1:5432  PostgreSQL (synthetic dataset)
```

| Component | Role |
| --- | --- |
| `api/` | FastAPI service: auth, synthetic credit files, deterministic scoring, disputes, OpenAPI |
| `portal/` | Static web UI for demo login, reports, score factors, disputes, and lab status |
| PostgreSQL | Persistent synthetic dataset |
| `scripts/seed.sh` | Idempotent seeder for 220+ synthetic consumers |
| `scans/` | Local Nmap, OWASP ZAP baseline/OpenAPI, k6, and `security-verify.py` scorecard |
| `infra/` | Terraform + Docker provider for the same local topology |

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

OpenAPI is always available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## Quickstart

```bash
cp .env.example .env
docker compose up --build
```

In a second terminal:

```bash
./scripts/seed.sh
```

Then open:

- Portal: [http://127.0.0.1:8080](http://127.0.0.1:8080)
- API docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Lab status: [http://127.0.0.1:8000/api/v1/lab/status](http://127.0.0.1:8000/api/v1/lab/status)

Switch hardening mode with:

```bash
LAB_MODE=hardened docker compose up --build
```

## Demo accounts

| Role | Username | Password |
| --- | --- | --- |
| Consumer | `consumer.demo` | `ConsumerDemo!2026` |
| Consumer (second file, IDOR demo) | `consumer.alt` | `ConsumerAlt!2026` |
| Lender | `lender.demo` | `LenderDemo!2026` |
| Admin | `admin.demo` | `AdminDemo!2026` |

`consumer.demo` is linked to `SYN-000001` (Avery Sample). `consumer.alt` is linked to `SYN-000002` (Jordan Placeholder).

## LAB_MODE comparison

Default mode is `baseline`. Set `LAB_MODE=hardened` to enable remediations, then re-run ZAP, Nmap, and the API tests to compare results.

| Control | `baseline` | `hardened` |
| --- | --- | --- |
| Object-level ownership on `/api/v1/reports/{id}`, `/scores/{id}`, `/consumers/{id}` | Any authenticated consumer can read another consumer's file | Consumers may only read their own file; lenders and admins retain bureau access |
| Dispute writes for another consumer | Allowed if the caller is authenticated | Consumers may only dispute their own file |
| Security headers (`X-Content-Type-Options`, `X-Frame-Options`, CSP, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Resource-Policy`) | Omitted on the API and portal | Set on API responses and portal nginx responses |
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
| JWT lifetime and logout | 8-hour tokens; logout clears the cookie only | HS256 pinning, 15-minute TTL, `POST /api/v1/auth/logout` revokes the token `jti` |
| Security audit log | Events are still recorded | Admin-only `/api/v1/admin/audit-logs` plus the portal Security Audit Log view |

Educational baseline checks:

1. Sign in as `consumer.demo` and request `/api/v1/reports/2`. Baseline returns Jordan Placeholder's file; hardened returns 403.
2. Run ZAP against the portal and API, then repeat in hardened mode and compare missing-header findings.
3. Hit `/debug/config` in baseline, then confirm it disappears in hardened mode.
4. Sign in as `admin.demo` and open **Security audit log** after failed logins, report pulls, or blocked webhooks.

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
# stack running in baseline
python3 scans/security-verify.py --base-url http://127.0.0.1:8000

# restart with LAB_MODE=hardened, reseed, then:
python3 scans/security-verify.py --base-url http://127.0.0.1:8000
```

The runner writes Markdown and JSON to `scans/reports/`, including `security-scorecard-<mode>-latest.md`. Baseline runs are expected to show `FINDING` on the weak controls; hardened runs are expected to show `PASS`.

OWASP ZAP OpenAPI scan against the local API definition:

```bash
./scans/zap-api.sh
```

Optional Compose profile (scans `http://api:8000/openapi.json` on the lab network):

```bash
docker compose --profile zap-api run --rm zap-api
```

## Scan and load-test commands

Run these from the repository root after the stack is up and seeded.

### Nmap

```bash
./scans/nmap.sh
```

Writes timestamped reports to `scans/reports/`. The script only scans `127.0.0.1`, `localhost`, or `::1`.

Optional Compose profile, scanning the lab network from inside Docker:

```bash
docker compose --profile nmap run --rm nmap
```

### OWASP ZAP baseline

```bash
./scans/zap-baseline.sh
```

Scans the local portal, API, and `/docs`, then writes HTML and JSON reports to `scans/reports/`. Requires `zap-baseline.py` or Docker.

Optional Compose profile:

```bash
docker compose --profile zap run --rm zap
```

### k6

```bash
K6_VUS=5 K6_DURATION=30s k6 run scans/k6-load.js
```

The script authenticates demo users, pulls consumer and lender reports, calculates scores, submits disputes, and checks lab status. Thresholds: HTTP failure rate `< 5%` and `p(95) < 800ms`.

Optional Compose profile:

```bash
docker compose --profile k6 run --rm k6
```

## Terraform

`infra/` provisions the same local Docker topology with the Docker provider. Ports stay bound to `127.0.0.1`.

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
ruff check app tests
pytest -q
```

The suite covers the scoring engine, synthetic seeding, API workflows, OWASP API Top 10 controls in both lab modes, audit-log persistence, and token revocation.

## Repository layout

```
api/                 FastAPI application and tests
portal/              Web UI and nginx proxy
scripts/seed.sh      Idempotent synthetic seeder
scans/               Nmap, ZAP baseline/OpenAPI, k6, and security-verify scorecard
infra/               Terraform Docker lab
docker-compose.yml   Local multi-service stack
```
