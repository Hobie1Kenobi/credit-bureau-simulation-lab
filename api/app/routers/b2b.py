from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.audit import emit_audit
from app.config import get_settings
from app.database import get_db
from app.models import Consumer, Dispute, Tradeline
from app.mtls import require_verified_mtls
from app.oauth import decode_b2b_token, token_scopes
from app.schemas import DisputeUpdate, TradelineCreate, TradelineOut
from app.services import dispute_out, load_consumer, touch_dispute, tradeline_out

router = APIRouter(prefix="/api/v1/b2b", tags=["b2b"])
bearer_scheme = HTTPBearer(auto_error=False)


def _b2b_payload(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> dict | None:
    settings = get_settings()
    if credentials and credentials.scheme.lower() == "bearer":
        token = credentials.credentials
        try:
            return decode_b2b_token(token)
        except HTTPException:
            if settings.hardened:
                raise
            return None
    if settings.hardened:
        raise HTTPException(status_code=401, detail="B2B bearer token required")
    return None


def require_b2b_scope(scope: str):
    def _checker(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict | None:
        settings = get_settings()
        require_verified_mtls(request)
        payload = _b2b_payload(request, credentials)
        if not settings.hardened:
            return payload
        if payload is None or scope not in token_scopes(payload):
            emit_audit(
                "unauthorized_access",
                outcome="denied",
                actor=None if payload is None else payload.get("client_id"),
                role="b2b",
                detail=f"Missing B2B scope {scope}",
                endpoint=request.url.path,
            )
            raise HTTPException(status_code=403, detail="Insufficient OAuth2 scope")
        return payload

    return _checker


@router.get("/consumers/{consumer_id}")
def b2b_get_consumer(
    consumer_id: int,
    db: Session = Depends(get_db),
    _payload: dict | None = Depends(require_b2b_scope("bureau:read")),
) -> dict:
    consumer = load_consumer(db, consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    return {
        "id": consumer.id,
        "public_id": consumer.public_id,
        "first_name": consumer.first_name,
        "last_name": consumer.last_name,
        "ssn": consumer.ssn,
        "credit_tier": consumer.credit_tier,
        "lab_notice": "SYNTHETIC LAB DATA ONLY",
    }


@router.post("/tradelines", response_model=TradelineOut)
def b2b_furnish_tradeline(
    payload: TradelineCreate,
    request: Request,
    db: Session = Depends(get_db),
    token_payload: dict | None = Depends(require_b2b_scope("tradelines:write")),
) -> TradelineOut:
    consumer = db.get(Consumer, payload.consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    if payload.account_type not in {"credit_card", "auto_loan", "mortgage", "student_loan", "collection"}:
        raise HTTPException(status_code=400, detail="Unsupported account_type")
    tradeline = Tradeline(
        consumer_id=consumer.id,
        furnisher_name=payload.furnisher_name or "B2B Furnisher",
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
    emit_audit(
        "sensitive_report_pull",
        outcome="allowed",
        db=db,
        actor=None if token_payload is None else token_payload.get("client_id"),
        role="b2b",
        detail=f"B2B furnished tradeline for consumer {consumer.id}",
        endpoint=request.url.path,
    )
    return tradeline_out(tradeline)


@router.patch("/disputes/{dispute_id}")
def b2b_resolve_dispute(
    dispute_id: int,
    payload: DisputeUpdate,
    request: Request,
    db: Session = Depends(get_db),
    token_payload: dict | None = Depends(require_b2b_scope("disputes:resolve")),
) -> dict:
    dispute = db.get(Dispute, dispute_id)
    if dispute is None:
        raise HTTPException(status_code=404, detail="Dispute not found")
    if payload.status not in {"submitted", "under_review", "resolved", "rejected"}:
        raise HTTPException(status_code=400, detail="Unsupported dispute status")
    dispute.status = payload.status
    if payload.resolution_note is not None:
        dispute.resolution_note = payload.resolution_note
    touch_dispute(dispute)
    db.commit()
    db.refresh(dispute)
    emit_audit(
        "dispute_modified",
        outcome="allowed",
        db=db,
        actor=None if token_payload is None else token_payload.get("client_id"),
        role="b2b",
        detail=f"B2B updated dispute {dispute.id} to {dispute.status}",
        endpoint=request.url.path,
    )
    return dispute_out(dispute)
