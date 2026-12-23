from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.auth import get_current_user, get_optional_user, require_privileged
from app.config import get_settings
from app.database import get_db
from app.demo_accounts import DEMO_ACCOUNTS
from app.models import AuditLog, Consumer, Dispute, Inquiry, Tradeline, User
from app.schemas import AuditLogOut
from app.seed import seed_database

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


@router.post("/seed")
def seed_lab(
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
) -> dict:
    settings = get_settings()
    if settings.hardened:
        if user is None or user.role != "admin":
            raise HTTPException(status_code=401, detail="Admin authentication required")
    result = seed_database(db)
    result["lab_mode"] = settings.lab_mode
    result["demo_accounts"] = [
        {"username": item["username"], "role": item["role"], "password": item["password"]}
        for item in DEMO_ACCOUNTS
    ]
    return result


@router.get("/stats")
def admin_stats(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_privileged(user, {"admin"}, request, db, "admin stats")
    return {
        "consumers": db.query(Consumer).count(),
        "tradelines": db.query(Tradeline).count(),
        "inquiries": db.query(Inquiry).count(),
        "disputes": db.query(Dispute).count(),
        "users": db.query(User).count(),
        "open_disputes": db.query(Dispute)
        .filter(Dispute.status.in_(("submitted", "under_review")))
        .count(),
        "audit_events": db.query(AuditLog).count(),
    }


@router.get("/audit-logs")
def list_audit_logs(
    request: Request,
    event_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    require_privileged(user, {"admin"}, request, db, "audit log access")
    query = db.query(AuditLog)
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)
    rows = query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(limit).all()
    return [AuditLogOut.model_validate(item, from_attributes=True).model_dump(mode="json") for item in rows]
