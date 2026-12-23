from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.access import assert_consumer_access, resolve_consumer_id_for_write
from app.audit import emit_audit
from app.auth import get_current_user, require_privileged
from app.config import get_settings
from app.database import get_db
from app.models import Consumer, Dispute, Tradeline, User
from app.schemas import DisputeCreate, DisputeUpdate
from app.services import dispute_out, touch_dispute

router = APIRouter(prefix="/api/v1/disputes", tags=["disputes"])

ALLOWED_STATUSES = {"submitted", "under_review", "resolved", "rejected"}
DISPUTE_WRITE_FIELDS = {
    "consumer_id",
    "tradeline_id",
    "submitted_by",
    "reason",
    "status",
    "resolution_note",
    "internal_assignee",
    "bureau_notes",
}


@router.post("")
def create_dispute(
    payload: DisputeCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    consumer_id = resolve_consumer_id_for_write(user, payload.consumer_id)
    consumer = db.get(Consumer, consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    assert_consumer_access(user, consumer, request, db)
    if payload.tradeline_id is not None:
        tradeline = db.get(Tradeline, payload.tradeline_id)
        if tradeline is None or tradeline.consumer_id != consumer.id:
            raise HTTPException(status_code=400, detail="Tradeline does not belong to this consumer")
    dispute = Dispute(
        consumer_id=consumer.id,
        tradeline_id=payload.tradeline_id,
        submitted_by=user.username,
        reason=payload.reason,
        status="submitted",
        internal_assignee="unassigned",
        bureau_notes="Synthetic intake queue. Not visible in hardened projections.",
    )
    db.add(dispute)
    db.commit()
    db.refresh(dispute)
    emit_audit(
        "dispute_modified",
        outcome="allowed",
        db=db,
        actor=user.username,
        role=user.role,
        detail=f"Created dispute {dispute.id}",
        endpoint=request.url.path,
    )
    return dispute_out(dispute)


@router.get("")
def list_disputes(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    query = db.query(Dispute)
    if user.role == "consumer":
        query = query.filter(Dispute.consumer_id == user.consumer_id)
    disputes = query.order_by(Dispute.created_at.desc()).limit(200).all()
    return [dispute_out(item) for item in disputes]


@router.get("/{dispute_id}")
def get_dispute(
    dispute_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    dispute = db.get(Dispute, dispute_id)
    if dispute is None:
        raise HTTPException(status_code=404, detail="Dispute not found")
    consumer = db.get(Consumer, dispute.consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    assert_consumer_access(user, consumer, request, db)
    return dispute_out(dispute)


@router.patch("/{dispute_id}")
async def update_dispute(
    dispute_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_privileged(user, {"admin"}, request, db, "dispute resolution")
    dispute = db.get(Dispute, dispute_id)
    if dispute is None:
        raise HTTPException(status_code=404, detail="Dispute not found")

    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON object required")

    settings = get_settings()
    if settings.hardened:
        try:
            parsed = DisputeUpdate.model_validate(payload)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from None
        updates = parsed.model_dump(exclude_unset=True)
    else:
        updates = {key: value for key, value in payload.items() if key in DISPUTE_WRITE_FIELDS}

    if "status" in updates and updates["status"] not in ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail="Unsupported dispute status")
    for key, value in updates.items():
        setattr(dispute, key, value)
    touch_dispute(dispute)
    db.commit()
    db.refresh(dispute)
    emit_audit(
        "dispute_modified",
        outcome="allowed",
        db=db,
        actor=user.username,
        role=user.role,
        detail=f"Updated dispute {dispute.id} to {dispute.status}",
        endpoint=request.url.path,
    )
    return dispute_out(dispute)
