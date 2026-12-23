from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.audit import emit_audit
from app.auth import (
    _token_from_request,
    bearer_scheme,
    create_access_token,
    decode_token,
    get_current_user,
    revoke_token,
    verify_password,
)
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.schemas import LoginRequest, TokenResponse, UserOut

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> TokenResponse:
    settings = get_settings()
    user = db.query(User).filter(User.username == payload.username).one_or_none()
    if user is None:
        emit_audit(
            "auth_failure",
            outcome="denied",
            db=db,
            actor=payload.username,
            detail="Unknown username" if not settings.hardened else "Invalid credentials",
            endpoint=request.url.path,
        )
        if settings.hardened:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown username")
    if not verify_password(payload.password, user.password_hash):
        emit_audit(
            "auth_failure",
            outcome="denied",
            db=db,
            actor=user.username,
            role=user.role,
            detail="Incorrect password" if not settings.hardened else "Invalid credentials",
            endpoint=request.url.path,
        )
        if settings.hardened:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect password")

    token = create_access_token(user)
    cookie_kwargs = {
        "key": "lab_session",
        "value": token,
        "httponly": settings.hardened,
        "samesite": "strict" if settings.hardened else "lax",
        "path": "/",
    }
    response.set_cookie(**cookie_kwargs)
    emit_audit(
        "auth_success",
        outcome="allowed",
        db=db,
        actor=user.username,
        role=user.role,
        endpoint=request.url.path,
    )
    return TokenResponse(
        access_token=token,
        role=user.role,
        display_name=user.display_name,
        consumer_id=user.consumer_id,
        lab_mode=settings.lab_mode,
        expires_in=settings.token_ttl_minutes * 60,
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    token = _token_from_request(request, credentials)
    revoked = False
    if settings.hardened:
        if not token:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
        try:
            payload = decode_token(token)
        except Exception:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from None
        username = payload.get("username")
        revoke_token(db, payload, username)
        emit_audit(
            "token_revoked",
            outcome="allowed",
            db=db,
            actor=username,
            role=payload.get("role"),
            endpoint=request.url.path,
        )
        revoked = True
    response.delete_cookie("lab_session", path="/")
    return {"status": "logged_out", "revoked": revoked}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(user, from_attributes=True)
