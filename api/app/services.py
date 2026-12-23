from datetime import date, datetime

from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.models import Consumer, Dispute, Inquiry, Tradeline
from app.schemas import (
    ConsumerSummary,
    DisputeOut,
    FactorBreakdown,
    InquiryOut,
    PaymentOut,
    ReportOut,
    ScoreOut,
    TradelineOut,
)
from app.scoring import InquiryInput, TradelineInput, calculate_score, utcnow


def consumer_summary(consumer: Consumer) -> dict:
    payload = ConsumerSummary.model_validate(consumer, from_attributes=True).model_dump(mode="json")
    if not get_settings().hardened:
        payload["internal_notes"] = consumer.internal_notes
        payload["risk_flag"] = consumer.risk_flag
        payload["created_at"] = consumer.created_at.isoformat() if consumer.created_at else None
    return payload


def tradeline_out(tradeline: Tradeline) -> TradelineOut:
    payments = sorted(tradeline.payments, key=lambda item: item.period)
    return TradelineOut(
        id=tradeline.id,
        furnisher_name=tradeline.furnisher_name,
        account_type=tradeline.account_type,
        account_mask=tradeline.account_mask,
        opened_on=tradeline.opened_on,
        closed_on=tradeline.closed_on,
        credit_limit=tradeline.credit_limit,
        current_balance=tradeline.current_balance,
        monthly_payment=tradeline.monthly_payment,
        status=tradeline.status,
        payment_status=tradeline.payment_status,
        payments=[PaymentOut(period=item.period, status=item.status) for item in payments],
    )


def inquiry_out(inquiry: Inquiry) -> InquiryOut:
    return InquiryOut.model_validate(inquiry, from_attributes=True)


def dispute_out(dispute: Dispute) -> dict:
    payload = DisputeOut.model_validate(dispute, from_attributes=True).model_dump(mode="json")
    if not get_settings().hardened:
        payload["internal_assignee"] = dispute.internal_assignee
        payload["bureau_notes"] = dispute.bureau_notes
    return payload


def load_consumer(db: Session, consumer_id: int) -> Consumer | None:
    return (
        db.query(Consumer)
        .options(
            selectinload(Consumer.tradelines).selectinload(Tradeline.payments),
            selectinload(Consumer.inquiries),
            selectinload(Consumer.disputes),
        )
        .filter(Consumer.id == consumer_id)
        .one_or_none()
    )


def score_consumer(consumer: Consumer, as_of: date | None = None) -> ScoreOut:
    tradelines = [
        TradelineInput(
            account_type=item.account_type,
            opened_on=item.opened_on,
            closed_on=item.closed_on,
            credit_limit=item.credit_limit,
            current_balance=item.current_balance,
            status=item.status,
            payment_status=item.payment_status,
            payment_statuses=tuple(payment.status for payment in item.payments),
        )
        for item in consumer.tradelines
    ]
    inquiries = [
        InquiryInput(inquiry_type=item.inquiry_type, inquired_on=item.inquired_on)
        for item in consumer.inquiries
    ]
    result = calculate_score(tradelines, inquiries, as_of=as_of)
    return ScoreOut(
        consumer_id=consumer.id,
        public_id=consumer.public_id,
        score=result.score,
        band=result.band,
        model=result.model,
        factors=[
            FactorBreakdown(
                name=factor.name,
                weight=factor.weight,
                score=factor.score,
                rating=factor.rating,
                detail=factor.detail,
            )
            for factor in result.factors
        ],
        calculated_at=utcnow(),
    )


def build_report(consumer: Consumer, lab_mode: str) -> dict:
    report = ReportOut(
        consumer=ConsumerSummary.model_validate(consumer, from_attributes=True),
        score=score_consumer(consumer),
        tradelines=[tradeline_out(item) for item in consumer.tradelines],
        inquiries=[inquiry_out(item) for item in consumer.inquiries],
        disputes=[DisputeOut.model_validate(item, from_attributes=True) for item in consumer.disputes],
        lab_mode=lab_mode,
    )
    payload = report.model_dump(mode="json")
    payload["consumer"] = consumer_summary(consumer)
    payload["disputes"] = [dispute_out(item) for item in consumer.disputes]
    return payload


def touch_dispute(dispute: Dispute) -> None:
    dispute.updated_at = datetime.utcnow()
