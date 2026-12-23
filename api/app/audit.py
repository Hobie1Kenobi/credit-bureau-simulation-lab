import json
import logging
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.context import actor_var, client_ip_var, endpoint_var, request_id_var, role_var
from app.database import SessionLocal
from app.models import AuditLog

logger = logging.getLogger("lab.audit")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

AUDIT_EVENTS = {
    "auth_success",
    "auth_failure",
    "unauthorized_access",
    "sensitive_report_pull",
    "dispute_modified",
    "rate_limit_exceeded",
    "webhook_blocked",
    "token_revoked",
}


def emit_audit(
    event_type: str,
    *,
    outcome: str,
    db: Session | None = None,
    actor: str | None = None,
    role: str | None = None,
    detail: str | None = None,
    endpoint: str | None = None,
    client_ip: str | None = None,
    request_id: str | None = None,
) -> dict:
    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "request_id": request_id or request_id_var.get() or "none",
        "event_type": event_type,
        "actor": actor if actor is not None else actor_var.get(),
        "role": role if role is not None else role_var.get(),
        "client_ip": client_ip or client_ip_var.get() or "unknown",
        "endpoint": endpoint or endpoint_var.get() or "",
        "outcome": outcome,
        "detail": detail,
    }
    logger.info(json.dumps(event, default=str))

    owns_session = db is None
    session = db or SessionLocal()
    try:
        session.add(
            AuditLog(
                timestamp=datetime.utcnow(),
                request_id=event["request_id"],
                event_type=event_type,
                actor=event["actor"],
                role=event["role"],
                client_ip=event["client_ip"],
                endpoint=event["endpoint"],
                outcome=outcome,
                detail=detail,
            )
        )
        session.commit()
    except Exception:
        session.rollback()
        logger.exception("failed to persist audit event")
    finally:
        if owns_session:
            session.close()
    return event
