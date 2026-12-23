from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.access import assert_consumer_access
from app.auth import get_current_user, require_roles
from app.config import get_settings
from app.database import get_db
from app.models import Consumer, Inquiry, Tradeline, User
from app.schemas import ConsumerSummary, ReportOut, ScoreOut, TradelineCreate, TradelineOut
from app.services import (
    build_report,
    consumer_summary,
    load_consumer,
    score_consumer,
    tradeline_out,
)

router = APIRouter(prefix="/api/v1", tags=["reports"])


def _get_consumer_or_404(db: Session, consumer_id: int) -> Consumer:
    consumer = load_consumer(db, consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    return consumer


@router.get("/consumers", response_model=list[ConsumerSummary])
def list_consumers(
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("lender", "admin")),
) -> list[ConsumerSummary]:
    query = db.query(Consumer)
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Consumer.last_name.ilike(like))
            | (Consumer.first_name.ilike(like))
            | (Consumer.public_id.ilike(like))
            | (Consumer.ssn.ilike(like))
        )
    consumers = query.order_by(Consumer.id.asc()).limit(50).all()
    return [consumer_summary(item) for item in consumers]


@router.get("/consumers/me", response_model=ConsumerSummary)
def my_consumer(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ConsumerSummary:
    if user.consumer_id is None:
        raise HTTPException(status_code=404, detail="No consumer file linked to this account")
    consumer = _get_consumer_or_404(db, user.consumer_id)
    return consumer_summary(consumer)


@router.get("/consumers/{consumer_id}", response_model=ConsumerSummary)
def get_consumer(
    consumer_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ConsumerSummary:
    consumer = _get_consumer_or_404(db, consumer_id)
    assert_consumer_access(user, consumer)
    return consumer_summary(consumer)


@router.get("/reports/me", response_model=ReportOut)
def my_report(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ReportOut:
    if user.consumer_id is None:
        raise HTTPException(status_code=404, detail="No consumer file linked to this account")
    consumer = _get_consumer_or_404(db, user.consumer_id)
    return build_report(consumer, get_settings().lab_mode)


@router.get("/reports/{consumer_id}", response_model=ReportOut)
def get_report(
    consumer_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ReportOut:
    consumer = _get_consumer_or_404(db, consumer_id)
    assert_consumer_access(user, consumer)
    return build_report(consumer, get_settings().lab_mode)


@router.post("/reports/{consumer_id}/pull", response_model=ReportOut)
def pull_report(
    consumer_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("lender", "admin")),
) -> ReportOut:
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
    consumer = _get_consumer_or_404(db, consumer_id)
    return build_report(consumer, get_settings().lab_mode)


@router.get("/scores/me", response_model=ScoreOut)
def my_score(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ScoreOut:
    if user.consumer_id is None:
        raise HTTPException(status_code=404, detail="No consumer file linked to this account")
    consumer = _get_consumer_or_404(db, user.consumer_id)
    return score_consumer(consumer)


@router.get("/scores/{consumer_id}", response_model=ScoreOut)
def get_score(
    consumer_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> ScoreOut:
    consumer = _get_consumer_or_404(db, consumer_id)
    assert_consumer_access(user, consumer)
    return score_consumer(consumer)


@router.post("/tradelines", response_model=TradelineOut)
def furnish_tradeline(
    payload: TradelineCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("lender", "admin")),
) -> TradelineOut:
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
