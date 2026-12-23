from app.database import SessionLocal
from app.models import Consumer, User
from app.seed import seed_database, synthetic_ssn


def test_synthetic_ssn_uses_reserved_invalid_range():
    assert synthetic_ssn(0) == "900-10-1000"
    assert synthetic_ssn(1).startswith("900-")


def test_seed_creates_demo_users_and_is_idempotent(client):
    db = SessionLocal()
    try:
        first = seed_database(db, consumer_count=12)
        second = seed_database(db, consumer_count=12)
        consumers = db.query(Consumer).all()
        users = {user.username for user in db.query(User).all()}
    finally:
        db.close()

    assert first["consumers"] >= 12
    assert second["idempotent"] is True
    assert second["created"] == 0
    assert users >= {"consumer.demo", "consumer.alt", "lender.demo", "admin.demo"}
    assert all(item.ssn.startswith("900-") for item in consumers)
    assert all(item.email.endswith("@example.test") for item in consumers)
    assert all(item.phone.startswith("555-01") for item in consumers)
