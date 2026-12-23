from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import Consumer, Dispute
from app.schemas import LabStatus

router = APIRouter(tags=["lab"])


@router.get("/health")
def health() -> dict:
    settings = get_settings()
    return {"status": "ok", "service": "credit-bureau-api", "lab_mode": settings.lab_mode}


@router.get("/api/v1/lab/status", response_model=LabStatus)
def lab_status(db: Session = Depends(get_db)) -> LabStatus:
    settings = get_settings()
    return LabStatus(
        service="credit-bureau-api",
        status="ok",
        lab_mode=settings.lab_mode,
        hardened=settings.hardened,
        consumer_count=db.query(Consumer).count(),
        open_disputes=db.query(Dispute).filter(Dispute.status.in_(("submitted", "under_review"))).count(),
    )
