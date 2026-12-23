from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.access import assert_consumer_access, resolve_consumer_id_for_write
from app.auth import get_current_user, require_roles
from app.database import get_db
from app.models import Consumer, Dispute, Tradeline, User
from app.schemas import DisputeCreate, DisputeOut, DisputeUpdate
from app.services import dispute_out, touch_dispute

router = APIRouter(prefix="/api/v1/disputes", tags=["disputes"])

ALLOWED_STATUSES = {"submitted", "under_review", "resolved", "rejected"}


@router.post("", response_model=DisputeOut)
def create_dispute(
    payload: DisputeCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> DisputeOut:
    consumer_id = resolve_consumer_id_for_write(user, payload.consumer_id)
    consumer = db.get(Consumer, consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    assert_consumer_access(user, consumer)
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
    )
    db.add(dispute)
    db.commit()
    db.refresh(dispute)
    return dispute_out(dispute)


@router.get("", response_model=list[DisputeOut])
def list_disputes(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[DisputeOut]:
    query = db.query(Dispute)
    if user.role == "consumer":
        query = query.filter(Dispute.consumer_id == user.consumer_id)
    disputes = query.order_by(Dispute.created_at.desc()).limit(200).all()
    return [dispute_out(item) for item in disputes]


@router.get("/{dispute_id}", response_model=DisputeOut)
def get_dispute(
    dispute_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> DisputeOut:
    dispute = db.get(Dispute, dispute_id)
    if dispute is None:
        raise HTTPException(status_code=404, detail="Dispute not found")
    consumer = db.get(Consumer, dispute.consumer_id)
    if consumer is None:
        raise HTTPException(status_code=404, detail="Consumer not found")
    assert_consumer_access(user, consumer)
    return dispute_out(dispute)


@router.patch("/{dispute_id}", response_model=DisputeOut)
def update_dispute(
    dispute_id: int,
    payload: DisputeUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> DisputeOut:
    if payload.status not in ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail="Unsupported dispute status")
    dispute = db.get(Dispute, dispute_id)
    if dispute is None:
        raise HTTPException(status_code=404, detail="Dispute not found")
    dispute.status = payload.status
    dispute.resolution_note = payload.resolution_note
    touch_dispute(dispute)
    db.commit()
    db.refresh(dispute)
    return dispute_out(dispute)
