from pathlib import Path

from jose import jwt

from app.config import get_settings
from app.keys import jwks_document
from tests.conftest import auth_header

ROOT = Path(__file__).resolve().parents[2]


def oauth_token(client, client_id: str, secret: str, scope: str | None = None) -> str:
    data = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": secret,
    }
    if scope:
        data["scope"] = scope
    response = client.post("/api/v1/oauth/token", data=data)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def mtls_headers() -> dict[str, str]:
    settings = get_settings()
    return {
        "X-Client-Cert-Verify": "SUCCESS",
        "X-Client-Cert-DN": "CN=furnisher.lab.local,O=Credit Bureau Simulation Lab",
        "X-Lab-Mtls-Proxy": settings.mtls_proxy_token,
    }


def test_jwks_publishes_rs256_key(client):
    well_known = client.get("/.well-known/jwks.json")
    alias = client.get("/api/v1/auth/jwks.json")
    assert well_known.status_code == 200
    assert alias.status_code == 200
    keys = well_known.json()["keys"]
    assert keys
    assert keys[0]["kty"] == "RSA"
    assert keys[0]["alg"] == "RS256"
    assert keys[0]["kid"] == get_settings().jwt_kid
    assert keys[0]["n"]
    assert keys[0]["e"]
    assert alias.json() == well_known.json()
    assert jwks_document()["keys"][0]["kid"] == keys[0]["kid"]


def test_oauth_client_credentials_issues_rs256_token(client):
    token = oauth_token(client, "furnisher.partner", "FurnisherPartner!2026", "bureau:read tradelines:write")
    header = jwt.get_unverified_header(token)
    claims = jwt.get_unverified_claims(token)
    assert header["alg"] == "RS256"
    assert header["kid"] == get_settings().jwt_kid
    assert claims["token_use"] == "b2b"
    assert "tradelines:write" in claims["scope"]


def test_oauth_rejects_bad_secret_and_unknown_scope(client):
    denied = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "furnisher.partner",
            "client_secret": "wrong-secret",
        },
    )
    assert denied.status_code == 401
    scope = client.post(
        "/api/v1/oauth/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "reader.partner",
            "client_secret": "ReaderPartner!2026",
            "scope": "tradelines:write",
        },
    )
    assert scope.status_code == 400


def test_baseline_b2b_works_without_mtls_or_scope(client):
    response = client.get("/api/v1/b2b/consumers/1")
    assert response.status_code == 200
    assert response.json()["ssn"].startswith("900-")
    furnish = client.post(
        "/api/v1/b2b/tradelines",
        json={
            "consumer_id": 1,
            "furnisher_name": "Baseline B2B",
            "account_type": "credit_card",
            "credit_limit": 400,
            "current_balance": 12,
        },
    )
    assert furnish.status_code == 200


def test_hardened_b2b_requires_scope_and_mtls(client, hardened):
    missing = client.get("/api/v1/b2b/consumers/1")
    assert missing.status_code in {401, 403}

    reader = oauth_token(client, "reader.partner", "ReaderPartner!2026")
    no_mtls = client.get("/api/v1/b2b/consumers/1", headers=auth_header(reader))
    assert no_mtls.status_code == 403

    allowed = client.get(
        "/api/v1/b2b/consumers/1",
        headers={**auth_header(reader), **mtls_headers()},
    )
    assert allowed.status_code == 200

    write = client.post(
        "/api/v1/b2b/tradelines",
        headers={**auth_header(reader), **mtls_headers()},
        json={
            "consumer_id": 1,
            "furnisher_name": "Should Fail",
            "account_type": "credit_card",
            "credit_limit": 100,
            "current_balance": 1,
        },
    )
    assert write.status_code == 403

    furnisher = oauth_token(client, "furnisher.partner", "FurnisherPartner!2026")
    furnished = client.post(
        "/api/v1/b2b/tradelines",
        headers={**auth_header(furnisher), **mtls_headers()},
        json={
            "consumer_id": 1,
            "furnisher_name": "Hardened B2B",
            "account_type": "credit_card",
            "credit_limit": 250,
            "current_balance": 5,
        },
    )
    assert furnished.status_code == 200


def test_hardened_rejects_spoofed_client_cert_headers(client, hardened):
    spoofed = client.get(
        "/health",
        headers={
            "X-Client-Cert-Verify": "SUCCESS",
            "X-Client-Cert-DN": "CN=furnisher.lab.local",
        },
    )
    assert spoofed.status_code == 403
    assert spoofed.json()["detail"] == "Untrusted client certificate headers"

    token = oauth_token(client, "reader.partner", "ReaderPartner!2026")
    b2b = client.get(
        "/api/v1/b2b/consumers/1",
        headers={
            **auth_header(token),
            "X-Client-Cert-Verify": "SUCCESS",
            "X-Client-Cert-DN": "CN=furnisher.lab.local",
        },
    )
    assert b2b.status_code == 403


def test_user_login_tokens_remain_hs256(client, hardened):
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "consumer.demo", "password": "ConsumerDemo!2026"},
    )
    token = response.json()["access_token"]
    assert jwt.get_unverified_header(token)["alg"] == "HS256"


def test_compose_and_waf_configs_encode_lab_controls():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    hardened = (ROOT / "docker-compose.hardened.yml").read_text(encoding="utf-8")
    waf = (ROOT / "waf" / "default.conf.template").read_text(encoding="utf-8")
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")

    assert "127.0.0.1:8080:8080" in compose
    assert "127.0.0.1:8443:8443" in compose
    assert "owasp/modsecurity-crs:nginx" in compose
    assert "edge-net" in compose
    assert "data-net" in compose
    assert "internal: true" in compose
    assert "920350" in (ROOT / "waf" / "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf").read_text(encoding="utf-8")
    assert "MODSEC_RULE_ENGINE" in compose
    assert "ports: !reset []" in hardened
    assert "cap_drop:" in hardened
    assert "no-new-privileges:true" in hardened
    assert "read_only: true" in hardened
    assert "X-Client-Cert-Verify" in waf
    assert "ssl_verify_client" in waf
    assert "proxy_pass http://portal:8080" in waf
    assert "proxy_pass http://api:8000" in waf
    assert "certs/" in gitignore
    assert "scans/reports/*" in gitignore
