from __future__ import annotations

import random
from datetime import date, timedelta

from sqlalchemy.orm import Session

from app.auth import hash_password
from app.config import get_settings
from app.demo_accounts import DEMO_ACCOUNTS
from app.models import Consumer, Dispute, Inquiry, PaymentHistory, Tradeline, User

FIRST_NAMES = (
    "Avery", "Jordan", "Riley", "Casey", "Quinn", "Morgan", "Reese", "Skyler",
    "Harper", "Rowan", "Finley", "Sage", "Cameron", "Drew", "Parker", "Emerson",
    "Hayden", "Kendall", "Logan", "Peyton", "Remy", "Shawn", "Taylor", "Jamie",
)
LAST_NAMES = (
    "Sample", "Placeholder", "Fixture", "Synthetic", "Labuser", "Demodata",
    "Mockford", "Testwell", "Fakename", "Simulant", "Exampleton", "Nullson",
)
CITIES = (
    ("Exampleville", "EX", "00001"),
    ("Faketown", "FK", "00002"),
    ("Lab City", "LB", "00003"),
    ("Mocksville", "MK", "00004"),
    ("Demopolis", "DM", "00005"),
    ("Sampleton", "SP", "00006"),
)
FURNISHERS = {
    "credit_card": ("Northbridge Card Lab", "Faketown Retail Card", "Example Union Visa"),
    "auto_loan": ("Synthetic Auto Finance", "Lab Motors Credit"),
    "mortgage": ("Placeholder Home Lending", "Demo Mortgage Co"),
    "student_loan": ("Fixture Education Finance",),
    "collection": ("Sample Recovery Bureau", "Lab Collections LLC"),
}
TIERS = ("excellent", "good", "fair", "poor", "thin")
AS_OF = date(2026, 12, 1)


def synthetic_ssn(index: int) -> str:
    serial = 1000 + index
    group = 10 + (index % 80)
    return f"900-{group:02d}-{serial:04d}"


def _period_list(months: int) -> list[str]:
    periods = []
    year, month = AS_OF.year, AS_OF.month
    for _ in range(months):
        periods.append(f"{year:04d}-{month:02d}")
        month -= 1
        if month == 0:
            month = 12
            year -= 1
    return list(reversed(periods))


def _payment_status_for_tier(tier: str, rng: random.Random) -> str:
    roll = rng.random()
    if tier == "excellent":
        return "current"
    if tier == "good":
        return "late_30" if roll < 0.04 else "current"
    if tier == "fair":
        if roll < 0.08:
            return "late_60"
        if roll < 0.18:
            return "late_30"
        return "current"
    if tier == "poor":
        if roll < 0.12:
            return "collection"
        if roll < 0.28:
            return "late_90"
        if roll < 0.45:
            return "late_60"
        if roll < 0.60:
            return "late_30"
        return "current"
    return "current" if roll < 0.9 else "late_30"


def _ensure_demo_users(db: Session, consumers: list[Consumer]) -> None:
    for account in DEMO_ACCOUNTS:
        user = db.query(User).filter(User.username == account["username"]).one_or_none()
        consumer_id = None
        if account["link_index"] is not None and consumers:
            consumer_id = consumers[account["link_index"]].id
        if user is None:
            db.add(
                User(
                    username=account["username"],
                    password_hash=hash_password(account["password"]),
                    role=account["role"],
                    display_name=account["display_name"],
                    consumer_id=consumer_id,
                )
            )
        else:
            user.password_hash = hash_password(account["password"])
            user.role = account["role"]
            user.display_name = account["display_name"]
            user.consumer_id = consumer_id
    db.commit()


def _add_tradeline(
    db: Session,
    consumer: Consumer,
    rng: random.Random,
    account_type: str,
    tier: str,
    opened_on: date,
) -> Tradeline:
    furnisher = rng.choice(FURNISHERS[account_type])
    mask = f"****{rng.randint(1000, 9999)}"
    if account_type == "credit_card":
        limit = float(rng.choice((1500, 3000, 5000, 8000, 12000, 20000)))
        if tier == "excellent":
            balance = round(limit * rng.uniform(0.02, 0.12), 2)
        elif tier == "good":
            balance = round(limit * rng.uniform(0.08, 0.28), 2)
        elif tier == "fair":
            balance = round(limit * rng.uniform(0.30, 0.55), 2)
        elif tier == "poor":
            balance = round(limit * rng.uniform(0.70, 1.05), 2)
        else:
            balance = round(limit * rng.uniform(0.10, 0.40), 2)
        monthly = round(max(balance * 0.03, 25), 2)
        status = "open"
    elif account_type == "collection":
        limit = 0.0
        balance = float(rng.choice((420, 860, 1450, 2300, 5100)))
        monthly = 0.0
        status = "collection"
    else:
        original = {
            "auto_loan": rng.choice((12000, 18000, 24000, 32000)),
            "mortgage": rng.choice((180000, 240000, 310000, 420000)),
            "student_loan": rng.choice((8000, 15000, 27000, 41000)),
        }[account_type]
        limit = float(original)
        paid_ratio = {
            "excellent": rng.uniform(0.45, 0.80),
            "good": rng.uniform(0.30, 0.65),
            "fair": rng.uniform(0.15, 0.45),
            "poor": rng.uniform(0.02, 0.25),
            "thin": rng.uniform(0.05, 0.20),
        }[tier]
        balance = round(original * (1 - paid_ratio), 2)
        monthly = round(original / (60 if account_type != "mortgage" else 360), 2)
        status = "open"

    payment_status = "collection" if account_type == "collection" else _payment_status_for_tier(tier, rng)
    tradeline = Tradeline(
        consumer_id=consumer.id,
        furnisher_name=furnisher,
        account_type=account_type,
        account_mask=mask,
        opened_on=opened_on,
        closed_on=None,
        credit_limit=limit,
        current_balance=balance,
        monthly_payment=monthly,
        status=status,
        payment_status=payment_status,
    )
    db.add(tradeline)
    db.flush()

    months = 6 if tier == "thin" else 18
    for period in _period_list(months):
        db.add(
            PaymentHistory(
                tradeline_id=tradeline.id,
                period=period,
                status=_payment_status_for_tier(tier, rng) if account_type != "collection" else "collection",
            )
        )
    return tradeline


def _build_consumer(db: Session, index: int, rng: random.Random) -> Consumer:
    first = FIRST_NAMES[index % len(FIRST_NAMES)]
    last = LAST_NAMES[index % len(LAST_NAMES)]
    city, state, postal = CITIES[index % len(CITIES)]
    if index == 0:
        first, last = "Avery", "Sample"
        tier = "good"
    elif index == 1:
        first, last = "Jordan", "Placeholder"
        tier = "fair"
    else:
        tier = TIERS[index % len(TIERS)]

    dob_year = 1958 + (index % 45)
    consumer = Consumer(
        public_id=f"SYN-{index + 1:06d}",
        first_name=first,
        last_name=last,
        ssn=synthetic_ssn(index),
        date_of_birth=date(dob_year, (index % 12) + 1, (index % 27) + 1),
        email=f"{first.lower()}.{last.lower()}{index + 1}@example.test",
        phone=f"555-01{(index % 100):02d}",
        address_line=f"{100 + index} Synthetic Way",
        city=city,
        state=state,
        postal_code=postal,
        credit_tier=tier,
        internal_notes=f"Synthetic bureau note for {first} {last}. Not for consumer display.",
        risk_flag="watch" if tier in {"fair", "poor"} else "clear",
    )
    db.add(consumer)
    db.flush()

    if tier == "thin":
        types = ["credit_card"]
        opened_span = 400
    elif tier == "excellent":
        types = ["credit_card", "credit_card", "auto_loan", "mortgage"]
        opened_span = 4200
    elif tier == "good":
        types = ["credit_card", "auto_loan", "student_loan"]
        opened_span = 2800
    elif tier == "fair":
        types = ["credit_card", "credit_card", "auto_loan"]
        opened_span = 1800
    else:
        types = ["credit_card", "auto_loan", "collection"]
        opened_span = 1600

    tradelines = []
    for offset, account_type in enumerate(types):
        opened_on = AS_OF - timedelta(days=opened_span - offset * 120 - rng.randint(0, 80))
        tradelines.append(_add_tradeline(db, consumer, rng, account_type, tier, opened_on))

    hard_count = {"excellent": 0, "good": 1, "fair": 3, "poor": 5, "thin": 1}[tier]
    for n in range(hard_count):
        db.add(
            Inquiry(
                consumer_id=consumer.id,
                inquirer_name=rng.choice(("Northbridge Synthetic Lending", "Faketown Auto", "Lab Card Co")),
                inquiry_type="hard",
                purpose=rng.choice(("credit_application", "auto_loan", "mortgage")),
                inquired_on=AS_OF - timedelta(days=20 + n * 40),
            )
        )
    db.add(
        Inquiry(
            consumer_id=consumer.id,
            inquirer_name="Consumer Self-View Lab",
            inquiry_type="soft",
            purpose="account_review",
            inquired_on=AS_OF - timedelta(days=12),
        )
    )

    if index % 11 == 0 and tradelines:
        db.add(
            Dispute(
                consumer_id=consumer.id,
                tradeline_id=tradelines[0].id,
                submitted_by="seed",
                reason="Synthetic dispute: payment posted to the wrong period on this tradeline.",
                status="submitted" if index % 22 == 0 else "under_review",
                internal_assignee="seed-queue",
                bureau_notes="Synthetic intake note. Hidden from hardened dispute projections.",
            )
        )
    return consumer


def _backfill_internal_fields(db: Session) -> None:
    consumers = db.query(Consumer).all()
    for consumer in consumers:
        if not consumer.internal_notes:
            consumer.internal_notes = (
                f"Synthetic bureau note for {consumer.first_name} {consumer.last_name}. "
                "Not for consumer display."
            )
        if not consumer.risk_flag:
            consumer.risk_flag = "watch" if consumer.credit_tier in {"fair", "poor"} else "clear"
    disputes = db.query(Dispute).all()
    for dispute in disputes:
        if not dispute.internal_assignee:
            dispute.internal_assignee = "seed-queue"
        if not dispute.bureau_notes:
            dispute.bureau_notes = "Synthetic intake note. Hidden from hardened dispute projections."
    db.commit()


def seed_database(db: Session, consumer_count: int | None = None) -> dict:
    settings = get_settings()
    target = settings.seed_consumer_count if consumer_count is None else consumer_count
    existing = db.query(Consumer).order_by(Consumer.id.asc()).all()
    created = 0
    if len(existing) < target:
        rng = random.Random(42)
        start = len(existing)
        for index in range(start, target):
            _build_consumer(db, index, rng)
            created += 1
        db.commit()
        existing = db.query(Consumer).order_by(Consumer.id.asc()).all()
    _ensure_demo_users(db, existing)
    _backfill_internal_fields(db)
    return {
        "consumers": db.query(Consumer).count(),
        "created": created,
        "users": db.query(User).count(),
        "tradelines": db.query(Tradeline).count(),
        "inquiries": db.query(Inquiry).count(),
        "disputes": db.query(Dispute).count(),
        "idempotent": created == 0,
    }


def print_demo_credentials() -> None:
    print("Demo accounts (synthetic lab only):")
    for account in DEMO_ACCOUNTS:
        print(f"  {account['role']:9}  {account['username']:16}  {account['password']}")
