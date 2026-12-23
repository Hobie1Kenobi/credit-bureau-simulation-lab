import os
import tempfile

os.environ["DATABASE_URL"] = "sqlite://"
os.environ.setdefault("LAB_MODE", "baseline")
os.environ["JWT_SECRET"] = "test-secret"
os.environ["JWT_KEY_DIR"] = tempfile.mkdtemp(prefix="lab-jwt-")

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import Base, SessionLocal, engine, init_db
from app.keys import clear_key_cache, ensure_rsa_keys
from app.main import app
from app.security import reset_rate_limiter
from app.seed import seed_database


@pytest.fixture(autouse=True)
def _reset_lab_state():
    get_settings.cache_clear()
    clear_key_cache()
    ensure_rsa_keys()
    reset_rate_limiter()
    Base.metadata.drop_all(bind=engine)
    init_db()
    db = SessionLocal()
    try:
        seed_database(db, consumer_count=12)
    finally:
        db.close()
    yield
    get_settings.cache_clear()
    clear_key_cache()
    reset_rate_limiter()


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def hardened(monkeypatch):
    monkeypatch.setenv("LAB_MODE", "hardened")
    get_settings.cache_clear()
    yield
    monkeypatch.setenv("LAB_MODE", "baseline")
    get_settings.cache_clear()


def login(client: TestClient, username: str, password: str) -> str:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
