from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.access import assert_consumer_access
from app.audit import emit_audit
from app.auth import get_current_user, require_privileged, require_roles
from app.config import get_settings
from app.database import get_db
from app.models import Consumer, Inquiry, Tradeline, User
from app.pagination import apply_page, resolve_page_window
from app.schemas import ConsumerUpdate, TradelineCreate, TradelineOut
from app.services import (
    build_report,
    consumer_summary,
    load_consumer,
    score_consumer,
    tradeline_out,
)

router = APIRouter(prefix="/api/v1", tags=["reports"])

CONSUMER_WRITE_FIELDS = {
    "first_name",
    "last_name",
    "ssn",
    "date_of_birth",
    "email",
    "phone",
    "address_line",
    "city",
    "state",
    "postal_code",
    "credit_tier",
    "public_id",
    "internal_notes",
    "risk_flag",
}


def _get_consumer_or_404(db: Session, consumer_id: int) -> Consumer:
    consumer = load_consumer(db, consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    return consumer


@router.get("/consumers")
def list_consumers(
    request: Request,
    q: str | None = Query(default=None),
    limit: int | None = Query(default=None),
    offset: int | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("lender", "admin")),
) -> list[dict]:
    page_size, start = resolve_page_window(limit, offset)
    query = db.query(Consumer)
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Consumer.last_name.ilike(like))
            | (Consumer.first_name.ilike(like))
            | (Consumer.public_id.ilike(like))
            | (Consumer.ssn.ilike(like))
        )
    consumers = apply_page(query.order_by(Consumer.id.asc()), page_size, start).all()
    return [consumer_summary(item) for item in consumers]


@router.get("/consumers/me")
def my_consumer(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    if user.consumer_id is None:
        raise HTTPException(status_code=404, detail="No consumer file linked to this account")
    consumer = _get_consumer_or_404(db, user.consumer_id)
    return consumer_summary(consumer)


@router.get("/exports/consumers")
def export_consumers(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_privileged(user, {"admin"}, request, db, "consumer export")
    consumers = db.query(Consumer).order_by(Consumer.id.asc()).all()
    emit_audit(
        "sensitive_report_pull",
        outcome="allowed",
        db=db,
        actor=user.username,
        role=user.role,
        detail=f"Exported {len(consumers)} synthetic consumers",
        endpoint=request.url.path,
    )
    return {
        "count": len(consumers),
        "consumers": [consumer_summary(item) for item in consumers],
        "lab_mode": get_settings().lab_mode,
    }


@router.get("/consumers/{consumer_id}")
def get_consumer(
    consumer_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    consumer = _get_consumer_or_404(db, consumer_id)
    assert_consumer_access(user, consumer, request, db)
    return consumer_summary(consumer)


@router.patch("/consumers/{consumer_id}")
async def update_consumer(
    consumer_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    consumer = db.get(Consumer, consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    assert_consumer_access(user, consumer, request, db)
    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON object required")

    settings = get_settings()
    if settings.hardened:
        try:
            parsed = ConsumerUpdate.model_validate(payload)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from None
        updates = parsed.model_dump(exclude_unset=True)
    else:
        updates = {key: value for key, value in payload.items() if key in CONSUMER_WRITE_FIELDS}

    for key, value in updates.items():
        setattr(consumer, key, value)
    db.commit()
    db.refresh(consumer)
    return consumer_summary(consumer)


@router.get("/tradelines")
def list_tradelines(
    consumer_id: int | None = Query(default=None),
    limit: int | None = Query(default=None),
    offset: int | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    page_size, start = resolve_page_window(limit, offset)
    query = db.query(Tradeline)
    if user.role == "consumer" and get_settings().hardened:
        if user.consumer_id is None:
            raise HTTPException(status_code=404, detail="No consumer file linked to this account")
        query = query.filter(Tradeline.consumer_id == user.consumer_id)
    elif consumer_id is not None:
        query = query.filter(Tradeline.consumer_id == consumer_id)
    tradelines = apply_page(query.order_by(Tradeline.id.asc()), page_size, start).all()
    results = []
    for item in tradelines:
        item.payments = item.payments or []
        payload = tradeline_out(item).model_dump(mode="json")
        payload["consumer_id"] = item.consumer_id
        results.append(payload)
    return results


@router.get("/reports/me")
def my_report(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    if user.consumer_id is None:
        raise HTTPException(status_code=404, detail="No consumer file linked to this account")
    consumer = _get_consumer_or_404(db, user.consumer_id)
    emit_audit(
        "sensitive_report_pull",
        outcome="allowed",
        db=db,
        actor=user.username,
        role=user.role,
        detail=f"Self report for consumer {consumer.id}",
        endpoint=request.url.path,
    )
    return build_report(consumer, get_settings().lab_mode)


@router.get("/reports/{consumer_id}")
def get_report(
    consumer_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    consumer = _get_consumer_or_404(db, consumer_id)
    assert_consumer_access(user, consumer, request, db)
    emit_audit(
        "sensitive_report_pull",
        outcome="allowed",
        db=db,
        actor=user.username,
        role=user.role,
        detail=f"Report lookup for consumer {consumer.id}",
        endpoint=request.url.path,
    )
    return build_report(consumer, get_settings().lab_mode)


@router.post("/reports/{consumer_id}/pull")
def pull_report(
    consumer_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("lender", "admin")),
) -> dict:
    consumer = _get_consumer_or_404(db, consumer_id)
    db.add(
        Inquiry(
            consumer_id=consumer.id,
            inquirer_name=user.display_name,
            inquiry_type="hard",
            purpose="lender_report_pull",
            inquired_on=date.today(),
        )
    )
    db.commit()
    emit_audit(
        "sensitive_report_pull",
        outcome="allowed",
        db=db,
        actor=user.username,
        role=user.role,
        detail=f"Lender pull for consumer {consumer.id}",
        endpoint=request.url.path,
    )
    consumer = _get_consumer_or_404(db, consumer_id)
    return build_report(consumer, get_settings().lab_mode)


@router.get("/scores/me")
def my_score(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    if user.consumer_id is None:
        raise HTTPException(status_code=404, detail="No consumer file linked to this account")
    consumer = _get_consumer_or_404(db, user.consumer_id)
    return score_consumer(consumer).model_dump(mode="json")


@router.get("/scores/{consumer_id}")
def get_score(
    consumer_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    consumer = _get_consumer_or_404(db, consumer_id)
    assert_consumer_access(user, consumer, request, db)
    return score_consumer(consumer).model_dump(mode="json")


@router.post("/tradelines", response_model=TradelineOut)
def furnish_tradeline(
    payload: TradelineCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> TradelineOut:
    require_privileged(user, {"lender", "admin"}, request, db, "tradeline furnishing")
    consumer = db.get(Consumer, payload.consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    if payload.account_type not in {"credit_card", "auto_loan", "mortgage", "student_loan", "collection"}:
        raise HTTPException(status_code=400, detail="Unsupported account_type")
    tradeline = Tradeline(
        consumer_id=consumer.id,
        furnisher_name=payload.furnisher_name or user.display_name,
        account_type=payload.account_type,
        account_mask="****0000",
        opened_on=date.today(),
        credit_limit=payload.credit_limit,
        current_balance=payload.current_balance,
        monthly_payment=payload.monthly_payment,
        status="collection" if payload.account_type == "collection" else "open",
        payment_status="current",
    )
    db.add(tradeline)
    db.commit()
    db.refresh(tradeline)
    tradeline.payments = []
    return tradeline_out(tradeline)
