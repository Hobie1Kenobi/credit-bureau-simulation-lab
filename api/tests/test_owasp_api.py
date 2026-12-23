from jose import jwt

from app.config import get_settings
from tests.conftest import auth_header, login


def test_baseline_bfla_allows_consumer_privileged_calls(client):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    furnish = client.post(
        "/api/v1/tradelines",
        headers=auth_header(token),
        json={
            "consumer_id": 1,
            "furnisher_name": "Baseline Furnisher",
            "account_type": "credit_card",
            "credit_limit": 800,
            "current_balance": 20,
        },
    )
    assert furnish.status_code == 200
    audit = client.get("/api/v1/admin/audit-logs", headers=auth_header(token))
    assert audit.status_code == 200
    export = client.get("/api/v1/exports/consumers", headers=auth_header(token))
    assert export.status_code == 200
    disputes = client.get("/api/v1/disputes", headers=auth_header(token)).json()
    if disputes:
        resolved = client.patch(
            f"/api/v1/disputes/{disputes[0]['id']}",
            headers=auth_header(token),
            json={"status": "under_review", "resolution_note": "Baseline BFLA"},
        )
        assert resolved.status_code == 200


def test_hardened_bfla_blocks_consumer_privileged_calls(client, hardened):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    furnish = client.post(
        "/api/v1/tradelines",
        headers=auth_header(token),
        json={
            "consumer_id": 1,
            "furnisher_name": "Hardened Furnisher",
            "account_type": "credit_card",
            "credit_limit": 800,
            "current_balance": 20,
        },
    )
    assert furnish.status_code == 403
    assert client.get("/api/v1/admin/audit-logs", headers=auth_header(token)).status_code == 403
    assert client.get("/api/v1/exports/consumers", headers=auth_header(token)).status_code == 403
    admin = login(client, "admin.demo", "AdminDemo!2026")
    disputes = client.get("/api/v1/disputes", headers=auth_header(admin)).json()
    assert disputes
    resolved = client.patch(
        f"/api/v1/disputes/{disputes[0]['id']}",
        headers=auth_header(token),
        json={"status": "resolved", "resolution_note": "should fail"},
    )
    assert resolved.status_code == 403


def test_baseline_bopla_mass_assignment_and_exposure(client):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    me = client.get("/api/v1/consumers/me", headers=auth_header(token)).json()
    assert "internal_notes" in me
    assert "risk_flag" in me
    patched = client.patch(
        f"/api/v1/consumers/{me['id']}",
        headers=auth_header(token),
        json={"credit_tier": "excellent", "internal_notes": "mass-assigned"},
    )
    assert patched.status_code == 200
    assert patched.json()["credit_tier"] == "excellent"
    assert patched.json()["internal_notes"] == "mass-assigned"
    disputes = client.get("/api/v1/disputes", headers=auth_header(token)).json()
    if disputes:
        assert "bureau_notes" in disputes[0]


def test_hardened_bopla_rejects_extra_fields_and_hides_internals(client, hardened):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    me = client.get("/api/v1/consumers/me", headers=auth_header(token)).json()
    assert "internal_notes" not in me
    assert "risk_flag" not in me
    patched = client.patch(
        f"/api/v1/consumers/{me['id']}",
        headers=auth_header(token),
        json={"credit_tier": "excellent", "email": me["email"]},
    )
    assert patched.status_code == 422
    allowed = client.patch(
        f"/api/v1/consumers/{me['id']}",
        headers=auth_header(token),
        json={"email": me["email"]},
    )
    assert allowed.status_code == 200
    assert allowed.json()["credit_tier"] == me["credit_tier"]
    disputes = client.get("/api/v1/disputes", headers=auth_header(token)).json()
    if disputes:
        assert "bureau_notes" not in disputes[0]
        assert "internal_assignee" not in disputes[0]


def test_baseline_unbounded_consumer_and_tradeline_queries(client):
    token = login(client, "lender.demo", "LenderDemo!2026")
    consumers = client.get("/api/v1/consumers", headers=auth_header(token))
    tradelines = client.get("/api/v1/tradelines?limit=500", headers=auth_header(token))
    assert consumers.status_code == 200
    assert tradelines.status_code == 200
    assert len(consumers.json()) == 12
    assert len(tradelines.json()) > 12


def test_hardened_pagination_caps(client, hardened):
    token = login(client, "lender.demo", "LenderDemo!2026")
    consumers = client.get("/api/v1/consumers", headers=auth_header(token))
    assert consumers.status_code == 200
    assert len(consumers.json()) <= 25
    too_big = client.get("/api/v1/consumers?limit=500", headers=auth_header(token))
    assert too_big.status_code == 400
    tradelines = client.get("/api/v1/tradelines?limit=500", headers=auth_header(token))
    assert tradelines.status_code == 400
    page = client.get("/api/v1/tradelines?limit=10&offset=0", headers=auth_header(token))
    assert page.status_code == 200
    assert len(page.json()) <= 10
    assert "X-RateLimit-Limit" in consumers.headers


def test_baseline_webhook_skips_ssrf_validation(client):
    token = login(client, "lender.demo", "LenderDemo!2026")
    metadata = client.post(
        "/api/v1/webhooks/validate",
        headers=auth_header(token),
        json={"target_url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert metadata.status_code == 200
    assert metadata.json()["allowed"] is True
    assert metadata.json()["network_call"] is False
    registered = client.post(
        "/api/v1/webhooks",
        headers=auth_header(token),
        json={"target_url": "http://127.0.0.1:9/lab-hook", "event_type": "tradeline.updated"},
    )
    assert registered.status_code == 200


def test_hardened_webhook_blocks_ssrf_targets(client, hardened):
    token = login(client, "lender.demo", "LenderDemo!2026")
    blocked_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/hook",
        "https://10.0.0.8/hook",
        "https://192.168.1.20/hook",
        "https://localhost/hook",
        "file:///etc/passwd",
        "https://metadata.google.internal/hook",
    ]
    for url in blocked_urls:
        response = client.post(
            "/api/v1/webhooks/validate",
            headers=auth_header(token),
            json={"target_url": url},
        )
        assert response.status_code == 200, url
        assert response.json()["allowed"] is False, url
        assert response.json()["network_call"] is False
        registered = client.post(
            "/api/v1/webhooks",
            headers=auth_header(token),
            json={"target_url": url, "event_type": "tradeline.updated"},
        )
        assert registered.status_code == 400, url
    allowed = client.post(
        "/api/v1/webhooks",
        headers=auth_header(token),
        json={"target_url": "https://hooks.example.test/bureau", "event_type": "tradeline.updated"},
    )
    assert allowed.status_code == 200


def test_baseline_logout_does_not_revoke_token(client):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    logout = client.post("/api/v1/auth/logout", headers=auth_header(token))
    assert logout.status_code == 200
    assert logout.json()["revoked"] is False
    me = client.get("/api/v1/auth/me", headers=auth_header(token))
    assert me.status_code == 200
    payload = jwt.get_unverified_claims(token)
    assert payload["exp"] - payload["iat"] >= 480 * 60 - 5


def test_hardened_logout_revokes_token_and_pins_hs256(client, hardened):
    settings = get_settings()
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "HS256"
    claims = jwt.get_unverified_claims(token)
    assert claims["exp"] - claims["iat"] <= settings.jwt_expire_minutes_hardened * 60 + 5
    me = client.get("/api/v1/auth/me", headers=auth_header(token))
    assert me.status_code == 200
    logout = client.post("/api/v1/auth/logout", headers=auth_header(token))
    assert logout.status_code == 200
    assert logout.json()["revoked"] is True
    reused = client.get("/api/v1/auth/me", headers=auth_header(token))
    assert reused.status_code == 401
    assert reused.json()["detail"] == "Token has been revoked"


def test_audit_log_events_are_persisted_and_filterable(client):
    failed = client.post(
        "/api/v1/auth/login",
        json={"username": "consumer.demo", "password": "wrong-password"},
    )
    assert failed.status_code == 401
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    client.get("/api/v1/reports/me", headers=auth_header(token))
    admin = login(client, "admin.demo", "AdminDemo!2026")
    logs = client.get("/api/v1/admin/audit-logs", headers=auth_header(admin))
    assert logs.status_code == 200
    events = {item["event_type"] for item in logs.json()}
    assert "auth_failure" in events
    assert "auth_success" in events
    assert "sensitive_report_pull" in events
    filtered = client.get(
        "/api/v1/admin/audit-logs?event_type=auth_failure",
        headers=auth_header(admin),
    )
    assert filtered.status_code == 200
    assert filtered.json()
    assert all(item["event_type"] == "auth_failure" for item in filtered.json())
    sample = filtered.json()[0]
    for field in ("timestamp", "request_id", "actor", "role", "client_ip", "endpoint", "outcome"):
        assert field in sample


def test_hardened_unauthorized_and_webhook_events(client, hardened):
    consumer = login(client, "consumer.demo", "ConsumerDemo!2026")
    denied = client.get("/api/v1/reports/2", headers=auth_header(consumer))
    assert denied.status_code == 403
    lender = login(client, "lender.demo", "LenderDemo!2026")
    blocked = client.post(
        "/api/v1/webhooks",
        headers=auth_header(lender),
        json={"target_url": "https://169.254.169.254/hook", "event_type": "tradeline.updated"},
    )
    assert blocked.status_code == 400
    client.post("/api/v1/auth/logout", headers=auth_header(consumer))
    admin = login(client, "admin.demo", "AdminDemo!2026")
    logs = client.get("/api/v1/admin/audit-logs?limit=200", headers=auth_header(admin)).json()
    events = {item["event_type"] for item in logs}
    assert "unauthorized_access" in events
    assert "webhook_blocked" in events
    assert "token_revoked" in events


def test_hardened_dispute_update_emits_audit_event(client, hardened):
    consumer = login(client, "consumer.demo", "ConsumerDemo!2026")
    report = client.get("/api/v1/reports/me", headers=auth_header(consumer)).json()
    created = client.post(
        "/api/v1/disputes",
        headers=auth_header(consumer),
        json={
            "tradeline_id": report["tradelines"][0]["id"],
            "reason": "Synthetic dispute used to confirm audit logging.",
        },
    )
    assert created.status_code == 200
    admin = login(client, "admin.demo", "AdminDemo!2026")
    updated = client.patch(
        f"/api/v1/disputes/{created.json()['id']}",
        headers=auth_header(admin),
        json={"status": "resolved", "resolution_note": "Audit coverage"},
    )
    assert updated.status_code == 200
    logs = client.get(
        "/api/v1/admin/audit-logs?event_type=dispute_modified",
        headers=auth_header(admin),
    ).json()
    assert logs
