from tests.conftest import auth_header, login


def test_health_and_openapi(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    docs = client.get("/openapi.json")
    assert docs.status_code == 200
    paths = docs.json()["paths"]
    assert "/api/v1/auth/login" in paths
    assert "/api/v1/reports/{consumer_id}" in paths
    assert "/api/v1/disputes" in paths
    assert "/api/v1/webhooks" in paths
    assert "/api/v1/admin/audit-logs" in paths
    assert "/api/v1/exports/consumers" in paths
    assert "/api/v1/oauth/token" in paths
    assert "/.well-known/jwks.json" in paths
    assert "/api/v1/b2b/tradelines" in paths


def test_consumer_can_view_own_report_and_score(client):
    token = login(client, "consumer.demo", "ConsumerDemo!2026")
    me = client.get("/api/v1/auth/me", headers=auth_header(token))
    assert me.status_code == 200
    consumer_id = me.json()["consumer_id"]
    report = client.get("/api/v1/reports/me", headers=auth_header(token))
    assert report.status_code == 200
    body = report.json()
    assert body["consumer"]["id"] == consumer_id
    assert body["consumer"]["ssn"].startswith("900-")
    assert 300 <= body["score"]["score"] <= 850
    assert len(body["score"]["factors"]) == 5
    assert body["tradelines"]
    score = client.get(f"/api/v1/scores/{consumer_id}", headers=auth_header(token))
    assert score.status_code == 200
    assert score.json()["score"] == body["score"]["score"]


def test_lender_can_search_and_pull_report(client):
    token = login(client, "lender.demo", "LenderDemo!2026")
    listing = client.get("/api/v1/consumers?q=Sample", headers=auth_header(token))
    assert listing.status_code == 200
    assert listing.json()
    consumer_id = listing.json()[0]["id"]
    report = client.post(f"/api/v1/reports/{consumer_id}/pull", headers=auth_header(token))
    assert report.status_code == 200
    assert any(item["purpose"] == "lender_report_pull" for item in report.json()["inquiries"])


def test_dispute_workflow(client):
    consumer_token = login(client, "consumer.demo", "ConsumerDemo!2026")
    report = client.get("/api/v1/reports/me", headers=auth_header(consumer_token)).json()
    created = client.post(
        "/api/v1/disputes",
        headers=auth_header(consumer_token),
        json={
            "tradeline_id": report["tradelines"][0]["id"],
            "reason": "Synthetic lab dispute: balance does not match the statement.",
        },
    )
    assert created.status_code == 200
    dispute_id = created.json()["id"]
    listed = client.get("/api/v1/disputes", headers=auth_header(consumer_token))
    assert any(item["id"] == dispute_id for item in listed.json())

    admin_token = login(client, "admin.demo", "AdminDemo!2026")
    updated = client.patch(
        f"/api/v1/disputes/{dispute_id}",
        headers=auth_header(admin_token),
        json={"status": "resolved", "resolution_note": "Verified synthetic correction."},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "resolved"


def test_unauthenticated_report_is_rejected(client):
    response = client.get("/api/v1/reports/1")
    assert response.status_code == 401
