from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.audit import emit_audit
from app.auth import get_current_user, require_privileged
from app.config import get_settings
from app.database import get_db
from app.models import User, Webhook
from app.schemas import WebhookCreate, WebhookValidate
from app.ssrf import validate_webhook_url

router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])


def _dry_run(url: str) -> dict:
    settings = get_settings()
    allowed, reason = validate_webhook_url(url, hardened=settings.hardened)
    return {
        "target_url": url,
        "allowed": allowed,
        "reason": reason,
        "network_call": False,
        "lab_mode": settings.lab_mode,
        "note": "Dry-run only. This lab never performs outbound webhook fetches.",
    }


@router.post("/validate")
def validate_webhook(
    payload: WebhookValidate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_privileged(user, {"lender", "admin"}, request, db, "webhook validation")
    result = _dry_run(payload.target_url)
    if not result["allowed"]:
        emit_audit(
            "webhook_blocked",
            outcome="denied",
            db=db,
            actor=user.username,
            role=user.role,
            detail=result["reason"],
            endpoint=request.url.path,
        )
    return result


@router.post("")
def register_webhook(
    payload: WebhookCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    require_privileged(user, {"lender", "admin"}, request, db, "webhook registration")
    result = _dry_run(payload.target_url)
    if not result["allowed"]:
        emit_audit(
            "webhook_blocked",
            outcome="denied",
            db=db,
            actor=user.username,
            role=user.role,
            detail=result["reason"],
            endpoint=request.url.path,
        )
        raise HTTPException(status_code=400, detail=result["reason"])
    webhook = Webhook(
        owner_username=user.username,
        target_url=payload.target_url,
        event_type=payload.event_type,
    )
    db.add(webhook)
    db.commit()
    db.refresh(webhook)
    return {
        "id": webhook.id,
        "target_url": webhook.target_url,
        "event_type": webhook.event_type,
        "owner_username": webhook.owner_username,
        "validation": result,
    }


@router.get("")
def list_webhooks(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[dict]:
    require_privileged(user, {"lender", "admin"}, request, db, "webhook listing")
    query = db.query(Webhook)
    if get_settings().hardened and user.role != "admin":
        query = query.filter(Webhook.owner_username == user.username)
    rows = query.order_by(Webhook.id.asc()).all()
    return [
        {
            "id": item.id,
            "target_url": item.target_url,
            "event_type": item.event_type,
            "owner_username": item.owner_username,
        }
        for item in rows
    ]
