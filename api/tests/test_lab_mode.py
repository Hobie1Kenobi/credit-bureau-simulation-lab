from app.config import get_settings
from tests.conftest import auth_header, login


def test_baseline_omits_hardening_headers(client):
    response = client.get("/health")
    assert response.headers.get("X-Lab-Mode") == "baseline"
    assert "X-Content-Type-Options" not in response.headers
    assert "X-Frame-Options" not in response.headers
    assert "Content-Security-Policy" not in response.headers


def test_hardened_sets_security_headers(client, hardened):
    response = client.get("/health")
    assert response.headers.get("X-Lab-Mode") == "hardened"
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in response.headers
    assert response.headers.get("Referrer-Policy") == "no-referrer"
    assert response.headers.get("Cross-Origin-Resource-Policy") == "same-origin"


def test_baseline_allows_cross_consumer_report_lookup(client):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    me = client.get("/api/v1/auth/me", headers=auth_header(token)).json()
    other_id = me["consumer_id"] + 1
    response = client.get(f"/api/v1/reports/{other_id}", headers=auth_header(token))
    assert response.status_code == 200
    assert response.json()["consumer"]["id"] == other_id


def test_hardened_blocks_cross_consumer_report_lookup(client, hardened):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    me = client.get("/api/v1/auth/me", headers=auth_header(token)).json()
    other_id = me["consumer_id"] + 1
    response = client.get(f"/api/v1/reports/{other_id}", headers=auth_header(token))
    assert response.status_code == 403


def test_baseline_login_errors_distinguish_username_and_password(client):
    missing = client.post(
        "/api/v1/auth/login",
        json={"username": "nobody.demo", "password": "wrong-password"},
    )
    bad_password = client.post(
        "/api/v1/auth/login",
        json={"username": "consumer.demo", "password": "wrong-password"},
    )
    assert missing.status_code == 401
    assert bad_password.status_code == 401
    assert missing.json()["detail"] == "Unknown username"
    assert bad_password.json()["detail"] == "Incorrect password"


def test_hardened_login_errors_are_generic(client, hardened):
    missing = client.post(
        "/api/v1/auth/login",
        json={"username": "nobody.demo", "password": "wrong-password"},
    )
    bad_password = client.post(
        "/api/v1/auth/login",
        json={"username": "consumer.demo", "password": "wrong-password"},
    )
    assert missing.json()["detail"] == "Invalid credentials"
    assert bad_password.json()["detail"] == "Invalid credentials"


def test_baseline_debug_config_is_exposed(client):
    response = client.get("/debug/config")
    assert response.status_code == 200
    body = response.json()
    assert body["lab_mode"] == "baseline"
    assert "jwt_secret" in body


def test_hardened_debug_config_is_hidden(client, hardened):
    response = client.get("/debug/config")
    assert response.status_code == 404


def test_baseline_seed_does_not_require_admin(client):
    response = client.post("/api/v1/admin/seed")
    assert response.status_code == 200
    assert response.json()["consumers"] >= 12


def test_hardened_seed_requires_admin(client, hardened):
    denied = client.post("/api/v1/admin/seed")
    assert denied.status_code == 401
    token = login(client, "admin.demo", "AdminDemo!2026")
    allowed = client.post("/api/v1/admin/seed", headers=auth_header(token))
    assert allowed.status_code == 200


def test_hardened_login_rate_limit(client, hardened, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_LOGIN_PER_MINUTE", "5")
    get_settings.cache_clear()
    statuses = []
    for _ in range(7):
        response = client.post(
            "/api/v1/auth/login",
            json={"username": "consumer.demo", "password": "wrong-password"},
        )
        statuses.append(response.status_code)
    assert 429 in statuses
    assert statuses.count(401) == 5


def test_baseline_login_cookie_is_not_httponly(client):
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "consumer.demo", "password": "ConsumerDemo!2026"},
    )
    cookie = response.headers.get("set-cookie", "")
    assert "lab_session=" in cookie
    assert "HttpOnly" not in cookie


def test_hardened_login_cookie_is_httponly(client, hardened):
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "consumer.demo", "password": "ConsumerDemo!2026"},
    )
    cookie = response.headers.get("set-cookie", "")
    assert "lab_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie or "SameSite=Strict" in cookie
