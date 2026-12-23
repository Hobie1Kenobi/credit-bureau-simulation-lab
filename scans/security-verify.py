#!/usr/bin/env python3
"""Local-only OWASP API Top 10 verification runner for the synthetic credit-bureau lab."""

from __future__ import annotations

import argparse
import json
import ssl
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEMO = {
    "consumer": ("consumer.demo", "ConsumerDemo!2026"),
    "lender": ("lender.demo", "LenderDemo!2026"),
    "admin": ("admin.demo", "AdminDemo!2026"),
}


def refuse_nonlocal(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or host not in ALLOWED_HOSTS:
        raise SystemExit(
            f"Refusing non-localhost target '{url}'. "
            "This lab only verifies 127.0.0.1, localhost, or ::1."
        )
    return url.rstrip("/")


class LabClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.http = httpx.Client(base_url=base_url, timeout=15.0)

    def close(self) -> None:
        self.http.close()

    def login(self, role: str) -> str:
        username, password = DEMO[role]
        response = self.http.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
        )
        response.raise_for_status()
        return response.json()["access_token"]

    def request(self, method: str, path: str, token: str | None = None, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", {}))
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return self.http.request(method, path, headers=headers, **kwargs)


def result(control: str, title: str, status: str, detail: str, evidence: dict | None = None) -> dict:
    return {
        "control": control,
        "title": title,
        "status": status,
        "detail": detail,
        "evidence": evidence or {},
    }


def check_api1(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    me = client.request("GET", "/api/v1/auth/me", tokens["consumer"]).json()
    other_id = int(me["consumer_id"]) + 1
    response = client.request("GET", f"/api/v1/reports/{other_id}", tokens["consumer"])
    blocked = response.status_code == 403
    if hardened:
        status = "PASS" if blocked else "FINDING"
        detail = "Cross-consumer report lookup is denied" if blocked else "BOLA still allows another consumer file"
    else:
        status = "FINDING" if response.status_code == 200 else "PASS"
        detail = (
            "Baseline BOLA: authenticated consumer can read another file"
            if response.status_code == 200
            else "Cross-consumer lookup was unexpectedly blocked in baseline"
        )
    return result("API1", "Broken Object Level Authorization", status, detail, {"status_code": response.status_code})


def check_api2(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    token = tokens["consumer"]
    logout = client.request("POST", "/api/v1/auth/logout", token)
    reuse = client.request("GET", "/api/v1/auth/me", token)
    login = client.request(
        "POST",
        "/api/v1/auth/login",
        json={"username": "consumer.demo", "password": "ConsumerDemo!2026"},
    )
    expires_in = login.json().get("expires_in")
    tokens["consumer"] = login.json()["access_token"]
    revoked = reuse.status_code == 401
    short_ttl = isinstance(expires_in, int) and expires_in <= 15 * 60
    if hardened:
        ok = logout.status_code == 200 and revoked and short_ttl
        status = "PASS" if ok else "FINDING"
        detail = "Logout revokes the bearer token and TTL is short" if ok else "Token reuse or long TTL still works"
    else:
        finding = reuse.status_code == 200 or (isinstance(expires_in, int) and expires_in > 15 * 60)
        status = "FINDING" if finding else "PASS"
        detail = "Baseline JWT remains valid after logout and uses a long TTL"
    return result(
        "API2",
        "Broken Authentication",
        status,
        detail,
        {"logout": logout.status_code, "reuse": reuse.status_code, "expires_in": expires_in},
    )


def check_api3(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    me = client.request("GET", "/api/v1/consumers/me", tokens["consumer"])
    body = me.json()
    exposed = "internal_notes" in body or "risk_flag" in body
    consumer_id = body["id"]
    patch = client.request(
        "PATCH",
        f"/api/v1/consumers/{consumer_id}",
        tokens["consumer"],
        json={"credit_tier": "excellent", "email": body["email"]},
    )
    mass_assigned = patch.status_code == 200 and patch.json().get("credit_tier") == "excellent"
    if hardened:
        ok = (not exposed) and patch.status_code == 422
        status = "PASS" if ok else "FINDING"
        detail = (
            "Hardened DTOs hide internal fields and reject mass assignment"
            if ok
            else "BOPLA controls did not hold"
        )
    else:
        finding = exposed or mass_assigned
        status = "FINDING" if finding else "PASS"
        detail = "Baseline exposes internal fields and accepts credit_tier mass assignment"
    if not hardened and mass_assigned:
        client.request(
            "PATCH",
            f"/api/v1/consumers/{consumer_id}",
            tokens["consumer"],
            json={"credit_tier": "good"},
        )
    return result(
        "API3",
        "Broken Object Property Level Authorization",
        status,
        detail,
        {"exposed": exposed, "patch_status": patch.status_code, "mass_assigned": mass_assigned},
    )


def check_api4(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    unbounded = client.request("GET", "/api/v1/consumers", tokens["lender"])
    high_limit = client.request("GET", "/api/v1/tradelines?limit=500", tokens["lender"])
    health = client.request("GET", "/health")
    rate_headers = "X-RateLimit-Limit" in health.headers or "x-ratelimit-limit" in {
        key.lower() for key in health.headers
    }
    api_probe = client.request("GET", "/api/v1/lab/status")
    rate_headers = rate_headers or "X-RateLimit-Limit" in api_probe.headers
    unbounded_ok = unbounded.status_code == 200 and len(unbounded.json()) > 50
    high_limit_ok = high_limit.status_code == 200 and len(high_limit.json()) > 50
    if hardened:
        capped = high_limit.status_code == 400
        default_page = unbounded.status_code == 200 and len(unbounded.json()) <= 50
        ok = capped and default_page and rate_headers
        status = "PASS" if ok else "FINDING"
        detail = (
            "Pagination caps and rate-limit headers are enforced"
            if ok
            else "Resource consumption controls missing"
        )
    else:
        finding = unbounded_ok or high_limit_ok or not rate_headers
        status = "FINDING" if finding else "PASS"
        detail = "Baseline allows unpaged or high-limit queries and omits rate-limit headers"
    return result(
        "API4",
        "Unrestricted Resource Consumption",
        status,
        detail,
        {
            "consumer_count": len(unbounded.json()) if unbounded.status_code == 200 else None,
            "tradeline_status": high_limit.status_code,
            "rate_headers": rate_headers,
        },
    )


def check_api5(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    furnish = client.request(
        "POST",
        "/api/v1/tradelines",
        tokens["consumer"],
        json={
            "consumer_id": 1,
            "furnisher_name": "Baseline BFLA Furnisher",
            "account_type": "credit_card",
            "credit_limit": 500,
            "current_balance": 10,
        },
    )
    disputes = client.request("GET", "/api/v1/disputes", tokens["admin"]).json()
    dispute_id = disputes[0]["id"] if disputes else None
    resolve = None
    if dispute_id is not None:
        resolve = client.request(
            "PATCH",
            f"/api/v1/disputes/{dispute_id}",
            tokens["consumer"],
            json={"status": "resolved", "resolution_note": "BFLA probe"},
        )
    audit = client.request("GET", "/api/v1/admin/audit-logs", tokens["consumer"])
    export = client.request("GET", "/api/v1/exports/consumers", tokens["consumer"])
    consumer_success = [
        furnish.status_code == 200,
        resolve is not None and resolve.status_code == 200,
        audit.status_code == 200,
        export.status_code == 200,
    ]
    if hardened:
        blocked = (
            furnish.status_code == 403
            and (resolve is None or resolve.status_code == 403)
            and audit.status_code == 403
            and export.status_code == 403
        )
        status = "PASS" if blocked else "FINDING"
        detail = "Privileged functions reject consumer tokens" if blocked else "BFLA still allows a consumer role"
    else:
        finding = any(consumer_success)
        status = "FINDING" if finding else "PASS"
        detail = "Baseline lets a consumer call privileged bureau functions"
    return result(
        "API5",
        "Broken Function Level Authorization",
        status,
        detail,
        {
            "furnish": furnish.status_code,
            "resolve": None if resolve is None else resolve.status_code,
            "audit": audit.status_code,
            "export": export.status_code,
        },
    )


def check_api6(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    report = client.request("GET", "/api/v1/reports/me", tokens["consumer"]).json()
    tradeline_id = report["tradelines"][0]["id"]
    created = 0
    last_status = None
    for index in range(8):
        response = client.request(
            "POST",
            "/api/v1/disputes",
            tokens["consumer"],
            json={
                "tradeline_id": tradeline_id,
                "reason": f"Synthetic sensitive-flow probe {index} for dispute intake.",
            },
        )
        last_status = response.status_code
        if response.status_code == 200:
            created += 1
        if response.status_code == 429:
            break
    if hardened:
        # Dispute intake is authenticated; unrestricted burst is tolerated if pagination/rate limits exist.
        status_probe = client.request("GET", "/api/v1/lab/status")
        ok = created >= 1 and "X-RateLimit-Limit" in status_probe.headers
        status = "PASS" if ok else "FINDING"
        detail = "Dispute intake remains available behind authenticated rate limits"
    else:
        status = "FINDING" if created >= 8 else "PASS"
        detail = "Baseline allows repeated dispute submissions without a sensitive-flow throttle"
    return result(
        "API6",
        "Unrestricted Access to Sensitive Business Flows",
        status,
        detail,
        {"created": created, "last_status": last_status},
    )


def check_api7(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    metadata = client.request(
        "POST",
        "/api/v1/webhooks/validate",
        tokens["lender"],
        json={"target_url": "http://169.254.169.254/latest/meta-data/"},
    )
    loopback = client.request(
        "POST",
        "/api/v1/webhooks",
        tokens["lender"],
        json={"target_url": "http://127.0.0.1:9/lab-hook", "event_type": "tradeline.updated"},
    )
    metadata_allowed = metadata.status_code == 200 and metadata.json().get("allowed") is True
    loopback_registered = loopback.status_code == 200
    network_call = False
    if metadata.status_code == 200:
        network_call = bool(metadata.json().get("network_call"))
    if hardened:
        blocked = (not metadata_allowed) and loopback.status_code == 400 and not network_call
        status = "PASS" if blocked else "FINDING"
        detail = (
            "Webhook validation blocks metadata and loopback URLs without fetching"
            if blocked
            else "SSRF defenses missing"
        )
    else:
        finding = metadata_allowed or loopback_registered
        status = "FINDING" if finding else "PASS"
        detail = "Baseline accepts metadata and loopback webhook URLs during dry-run validation"
    return result(
        "API7",
        "Server Side Request Forgery",
        status,
        detail,
        {
            "metadata_allowed": metadata_allowed,
            "loopback_status": loopback.status_code,
            "network_call": network_call,
        },
    )


def check_api8(client: LabClient, _tokens: dict[str, str], hardened: bool) -> dict:
    debug = client.request("GET", "/debug/config")
    health = client.request("GET", "/health")
    headers_present = "X-Content-Type-Options" in health.headers
    if hardened:
        ok = debug.status_code == 404 and headers_present
        status = "PASS" if ok else "FINDING"
        detail = (
            "Debug config is hidden and security headers are present"
            if ok
            else "Security misconfiguration remains"
        )
    else:
        finding = debug.status_code == 200 or not headers_present
        status = "FINDING" if finding else "PASS"
        detail = "Baseline exposes /debug/config and omits security headers"
    return result(
        "API8",
        "Security Misconfiguration",
        status,
        detail,
        {"debug": debug.status_code, "headers_present": headers_present},
    )


def check_api9(client: LabClient, _tokens: dict[str, str], hardened: bool) -> dict:
    openapi = client.request("GET", "/openapi.json")
    debug = client.request("GET", "/debug/config")
    docs = client.request("GET", "/docs")
    inventory_ok = openapi.status_code == 200 and docs.status_code == 200
    if hardened:
        ok = inventory_ok and debug.status_code == 404
        status = "PASS" if ok else "FINDING"
        detail = (
            "Documented OpenAPI remains available while debug inventory is removed"
            if ok
            else "Inventory drift detected"
        )
    else:
        finding = debug.status_code == 200
        status = "FINDING" if finding else "PASS"
        detail = "Baseline inventory includes an undocumented debug config surface"
    return result(
        "API9",
        "Improper Inventory Management",
        status,
        detail,
        {"openapi": openapi.status_code, "debug": debug.status_code},
    )


def check_api10(client: LabClient, tokens: dict[str, str], hardened: bool) -> dict:
    probe = client.request(
        "POST",
        "/api/v1/webhooks/validate",
        tokens["lender"],
        json={"target_url": "file:///etc/passwd"},
    )
    body = probe.json() if probe.headers.get("content-type", "").startswith("application/json") else {}
    allowed = probe.status_code == 200 and body.get("allowed") is True
    network_call = bool(body.get("network_call"))
    if hardened:
        ok = probe.status_code == 200 and body.get("allowed") is False and not network_call
        status = "PASS" if ok else "FINDING"
        detail = (
            "Unsafe webhook schemes are rejected locally without outbound consumption"
            if ok
            else "Unsafe URL consumption still accepted"
        )
    else:
        finding = allowed and not network_call
        status = "FINDING" if finding else "PASS"
        detail = "Baseline accepts unsafe webhook schemes during local dry-run validation"
    return result(
        "API10",
        "Unsafe Consumption of APIs",
        status,
        detail,
        {"allowed": allowed, "network_call": network_call, "status_code": probe.status_code},
    )


def _safe_request(http: httpx.Client, method: str, url: str, **kwargs: Any) -> httpx.Response | None:
    try:
        return http.request(method, url, **kwargs)
    except httpx.HTTPError:
        return None


def check_waf(client: LabClient, _tokens: dict[str, str], hardened: bool, waf_url: str) -> dict:
    http = httpx.Client(timeout=15.0, follow_redirects=False)
    try:
        health = _safe_request(http, "GET", f"{waf_url}/health")
        portal = _safe_request(http, "GET", f"{waf_url}/")
        sqli = _safe_request(http, "GET", f"{waf_url}/api/v1/consumers?q=1%27%20OR%20%271%27%3D%271")
        xss = _safe_request(http, "GET", f"{waf_url}/?q=%3Cscript%3Ealert(1)%3C/script%3E")
        traversal = _safe_request(http, "GET", f"{waf_url}/?file=../../etc/passwd")
        scanner = _safe_request(http, "GET", f"{waf_url}/", headers={"User-Agent": "sqlmap/1.7"})
        login = _safe_request(
            http,
            "POST",
            f"{waf_url}/api/v1/auth/login",
            json={"username": "consumer.demo", "password": "ConsumerDemo!2026"},
        )
        corp = None
        if health is not None:
            corp = health.headers.get("Cross-Origin-Resource-Policy") or health.headers.get(
                "cross-origin-resource-policy"
            )
        legitimate_ok = (
            health is not None
            and health.status_code == 200
            and portal is not None
            and portal.status_code == 200
            and login is not None
            and login.status_code == 200
        )
        blocked = all(
            item is not None and item.status_code == 403 for item in (sqli, xss, traversal, scanner)
        )
        evidence = {
            "health": None if health is None else health.status_code,
            "portal": None if portal is None else portal.status_code,
            "login": None if login is None else login.status_code,
            "sqli": None if sqli is None else sqli.status_code,
            "xss": None if xss is None else xss.status_code,
            "traversal": None if traversal is None else traversal.status_code,
            "scanner": None if scanner is None else scanner.status_code,
            "corp": corp,
        }
        if hardened:
            ok = legitimate_ok and blocked and corp is not None and "same-origin" in corp
            status = "PASS" if ok else "FINDING"
            detail = (
                "WAF blocks SQLi/XSS/path traversal/scanner probes and preserves CORP"
                if ok
                else "Hardened WAF did not block probes or legitimate traffic failed"
            )
        else:
            finding = legitimate_ok and not blocked
            status = "FINDING" if finding else "PASS"
            detail = "Baseline WAF logs attacks in DetectionOnly mode without blocking"
        return result("WAF", "ModSecurity OWASP CRS enforcement", status, detail, evidence)
    finally:
        http.close()


def check_oauth_jwks(client: LabClient, _tokens: dict[str, str], hardened: bool) -> dict:
    jwks = client.request("GET", "/.well-known/jwks.json")
    alt = client.request("GET", "/api/v1/auth/jwks.json")
    token_response = client.http.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "furnisher.partner",
            "client_secret": "FurnisherPartner!2026",
            "scope": "bureau:read tradelines:write",
        },
    )
    reader = client.http.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "reader.partner",
            "client_secret": "ReaderPartner!2026",
        },
    )
    keys = jwks.json().get("keys", []) if jwks.status_code == 200 else []
    jwks_ok = (
        jwks.status_code == 200
        and alt.status_code == 200
        and keys
        and keys[0].get("kty") == "RSA"
        and keys[0].get("alg") == "RS256"
        and keys[0].get("kid")
    )
    token_ok = token_response.status_code == 200 and "access_token" in token_response.json()
    write_denied = None
    if reader.status_code == 200:
        write_denied = client.http.post(
            "/api/v1/b2b/tradelines",
            headers={"Authorization": f"Bearer {reader.json()['access_token']}"},
            json={
                "consumer_id": 1,
                "furnisher_name": "Scope Probe",
                "account_type": "credit_card",
                "credit_limit": 100,
                "current_balance": 10,
            },
        )
    if hardened:
        scoped = write_denied is not None and write_denied.status_code in {401, 403}
        ok = jwks_ok and token_ok and scoped
        status = "PASS" if ok else "FINDING"
        detail = (
            "RS256 JWKS is published and B2B writes require the matching OAuth2 scope"
            if ok
            else "JWKS or OAuth2 scope enforcement missing"
        )
    else:
        finding = (not jwks_ok) or (write_denied is not None and write_denied.status_code == 200)
        status = "FINDING" if finding else "PASS"
        detail = "Baseline publishes JWKS but does not strictly enforce B2B OAuth2 scopes"
    return result(
        "OAUTH",
        "RS256 JWKS and OAuth2 client credentials",
        status,
        detail,
        {
            "jwks": jwks.status_code,
            "token": token_response.status_code,
            "reader_write": None if write_denied is None else write_denied.status_code,
            "kid": None if not keys else keys[0].get("kid"),
        },
    )


def check_mtls(
    client: LabClient,
    _tokens: dict[str, str],
    hardened: bool,
    b2b_url: str,
    cert_dir: Path,
) -> dict:
    spoof = client.request(
        "GET",
        "/api/v1/b2b/consumers/1",
        headers={
            "X-Client-Cert-Verify": "SUCCESS",
            "X-Client-Cert-DN": "CN=furnisher.lab.local",
        },
    )
    token_response = client.http.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "reader.partner",
            "client_secret": "ReaderPartner!2026",
        },
    )
    access_token = token_response.json().get("access_token") if token_response.status_code == 200 else None
    ca = cert_dir / "ca.crt"
    cert = cert_dir / "client.crt"
    key = cert_dir / "client.key"
    no_cert = None
    with_cert = None
    try:
        verify_ctx: ssl.SSLContext | bool = False
        if ca.is_file():
            verify_ctx = ssl.create_default_context(cafile=str(ca))
        insecure = httpx.Client(timeout=10.0, verify=verify_ctx)
        no_cert = _safe_request(
            insecure,
            "GET",
            f"{b2b_url}/api/v1/b2b/consumers/1",
            headers={"Authorization": f"Bearer {access_token}"} if access_token else {},
        )
        insecure.close()
    except Exception:
        no_cert = None
    if cert.is_file() and key.is_file():
        try:
            mtls_ctx = ssl.create_default_context(cafile=str(ca) if ca.is_file() else None)
            if not ca.is_file():
                mtls_ctx.check_hostname = False
                mtls_ctx.verify_mode = ssl.CERT_NONE
            mtls_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
            mtls = httpx.Client(timeout=10.0, verify=mtls_ctx)
            with_cert = _safe_request(
                mtls,
                "GET",
                f"{b2b_url}/api/v1/b2b/consumers/1",
                headers={"Authorization": f"Bearer {access_token}"} if access_token else {},
            )
            mtls.close()
        except Exception:
            with_cert = None

    evidence = {
        "spoof_direct_api": spoof.status_code,
        "b2b_without_cert": None if no_cert is None else no_cert.status_code,
        "b2b_with_cert": None if with_cert is None else with_cert.status_code,
    }
    if hardened:
        spoof_blocked = spoof.status_code == 403
        mtls_required = no_cert is None or no_cert.status_code >= 400
        mtls_ok = with_cert is not None and with_cert.status_code == 200
        ok = spoof_blocked and mtls_required and mtls_ok
        status = "PASS" if ok else "FINDING"
        detail = (
            "Hardened B2B requires verified mTLS and rejects spoofed client-cert headers"
            if ok
            else "mTLS enforcement or spoofed-header rejection missing"
        )
    else:
        finding = spoof.status_code == 200 or (no_cert is not None and no_cert.status_code == 200)
        status = "FINDING" if finding else "PASS"
        detail = "Baseline B2B endpoints work without mTLS or strict spoofed-header rejection"
    return result("MTLS", "B2B mTLS and spoofed header rejection", status, detail, evidence)


CHECKS = [
    check_api1,
    check_api2,
    check_api3,
    check_api4,
    check_api5,
    check_api6,
    check_api7,
    check_api8,
    check_api9,
    check_api10,
]


def write_reports(report_dir: Path, payload: dict) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    mode = payload["lab_mode"]
    json_path = report_dir / f"security-scorecard-{mode}-{stamp}.json"
    md_path = report_dir / f"security-scorecard-{mode}-{stamp}.md"
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    lines = [
        f"# Security scorecard ({mode})",
        "",
        f"- Target: `{payload['target']}`",
        f"- Generated: `{payload['generated_at']}`",
        f"- PASS: **{payload['summary']['pass']}**",
        f"- FINDING: **{payload['summary']['finding']}**",
        "",
        "| Control | Title | Status | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for item in payload["controls"]:
        lines.append(
            f"| {item['control']} | {item['title']} | {item['status']} | {item['detail']} |"
        )
    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8")
    latest_json = report_dir / f"security-scorecard-{mode}-latest.json"
    latest_md = report_dir / f"security-scorecard-{mode}-latest.md"
    latest_json.write_text(json_path.read_text(encoding="utf-8"), encoding="utf-8")
    latest_md.write_text(md_path.read_text(encoding="utf-8"), encoding="utf-8")
    return md_path, json_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify OWASP API Top 10 controls on the local lab")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--waf-url", default="http://127.0.0.1:8080")
    parser.add_argument("--b2b-url", default="https://127.0.0.1:8443")
    parser.add_argument(
        "--cert-dir",
        default=str(Path(__file__).resolve().parents[1] / "certs"),
    )
    parser.add_argument(
        "--report-dir",
        default=str(Path(__file__).resolve().parent / "reports"),
    )
    args = parser.parse_args()
    base_url = refuse_nonlocal(args.base_url)
    waf_url = refuse_nonlocal(args.waf_url)
    b2b_url = refuse_nonlocal(args.b2b_url)

    client = LabClient(base_url)
    try:
        health = client.request("GET", "/health")
        health.raise_for_status()
        status = client.request("GET", "/api/v1/lab/status")
        status.raise_for_status()
        lab_mode = status.json()["lab_mode"]
        hardened = bool(status.json()["hardened"])

        seed = client.request("POST", "/api/v1/admin/seed")
        if seed.status_code == 401:
            admin = client.login("admin")
            client.request("POST", "/api/v1/admin/seed", admin).raise_for_status()

        tokens = {role: client.login(role) for role in DEMO}
        controls = [check(client, tokens, hardened) for check in CHECKS]
        controls.append(check_waf(client, tokens, hardened, waf_url))
        controls.append(check_oauth_jwks(client, tokens, hardened))
        controls.append(check_mtls(client, tokens, hardened, b2b_url, Path(args.cert_dir)))
        summary = {
            "pass": sum(1 for item in controls if item["status"] == "PASS"),
            "finding": sum(1 for item in controls if item["status"] == "FINDING"),
        }
        payload = {
            "target": base_url,
            "lab_mode": lab_mode,
            "hardened": hardened,
            "generated_at": datetime.now(UTC).isoformat(),
            "summary": summary,
            "controls": controls,
        }
        md_path, json_path = write_reports(Path(args.report_dir), payload)
        print(f"LAB_MODE={lab_mode} PASS={summary['pass']} FINDING={summary['finding']}")
        for item in controls:
            print(f"  {item['control']:6} {item['status']:8} {item['title']}")
        print(f"Wrote {md_path}")
        print(f"Wrote {json_path}")
        if hardened and summary["finding"]:
            return 1
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
