#!/usr/bin/env python3
"""Local-only OWASP API Top 10 verification runner for the synthetic credit-bureau lab."""

from __future__ import annotations

import argparse
import json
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
    parser.add_argument(
        "--report-dir",
        default=str(Path(__file__).resolve().parent / "reports"),
    )
    args = parser.parse_args()
    base_url = refuse_nonlocal(args.base_url)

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
            print(f"  {item['control']:5} {item['status']:8} {item['title']}")
        print(f"Wrote {md_path}")
        print(f"Wrote {json_path}")
        if hardened and summary["finding"]:
            return 1
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
