from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import get_optional_user, require_roles
from app.config import get_settings
from app.database import get_db
from app.demo_accounts import DEMO_ACCOUNTS
from app.models import Consumer, Dispute, Inquiry, Tradeline, User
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
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin")),
) -> dict:
    return {
        "consumers": db.query(Consumer).count(),
        "tradelines": db.query(Tradeline).count(),
        "inquiries": db.query(Inquiry).count(),
        "disputes": db.query(Dispute).count(),
        "users": db.query(User).count(),
        "open_disputes": db.query(Dispute)
        .filter(Dispute.status.in_(("submitted", "under_review")))
        .count(),
    }
