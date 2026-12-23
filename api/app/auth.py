from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.audit import emit_audit
from app.config import get_settings
from app.context import bind_actor
from app.database import get_db
from app.models import RevokedToken, User

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_access_token(user: User) -> str:
    settings = get_settings()
    issued = datetime.now(UTC)
    expire = issued + timedelta(minutes=settings.token_ttl_minutes)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "consumer_id": user.consumer_id,
        "jti": uuid4().hex,
        "iat": int(issued.timestamp()),
        "exp": expire,
    }
    algorithm = "HS256" if settings.hardened else settings.jwt_algorithm
    return jwt.encode(payload, settings.jwt_secret, algorithm=algorithm)


def decode_token(token: str) -> dict:
    settings = get_settings()
    if settings.hardened:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "HS256":
            raise JWTError("algorithm not allowed")
        return jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=settings.jwt_decode_algorithms,
        options={"verify_aud": False},
    )


def token_is_revoked(db: Session, payload: dict) -> bool:
    settings = get_settings()
    if not settings.hardened:
        return False
    jti = payload.get("jti")
    if not jti:
        return True
    return db.query(RevokedToken).filter(RevokedToken.jti == jti).one_or_none() is not None


def revoke_token(db: Session, payload: dict, username: str | None) -> None:
    jti = payload.get("jti")
    if not jti:
        return
    existing = db.query(RevokedToken).filter(RevokedToken.jti == jti).one_or_none()
    if existing is not None:
        return
    expires_at = None
    exp = payload.get("exp")
    if isinstance(exp, int | float):
        expires_at = datetime.fromtimestamp(exp, UTC)
    db.add(RevokedToken(jti=jti, username=username, expires_at=expires_at))
    db.commit()


def _token_from_request(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> str | None:
    if credentials and credentials.scheme.lower() == "bearer":
        return credentials.credentials
    cookie = request.cookies.get("lab_session")
    if cookie:
        return cookie
    return None


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    token = _token_from_request(request, credentials)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        payload = decode_token(token)
        user_id = int(payload.get("sub"))
    except (JWTError, TypeError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from None
    if token_is_revoked(db, payload):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked")
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    bind_actor(user.username, user.role)
    request.state.user = user
    request.state.token_payload = payload
    return user


def get_optional_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    token = _token_from_request(request, credentials)
    if not token:
        return None
    try:
        payload = decode_token(token)
        user_id = int(payload.get("sub"))
    except (JWTError, TypeError, ValueError):
        return None
    if token_is_revoked(db, payload):
        return None
    user = db.get(User, user_id)
    if user is not None:
        bind_actor(user.username, user.role)
        request.state.user = user
        request.state.token_payload = payload
    return user


def require_roles(*roles: str):
    def _checker(
        request: Request,
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if user.role not in roles:
            emit_audit(
                "unauthorized_access",
                outcome="denied",
                db=db,
                actor=user.username,
                role=user.role,
                detail=f"Required role in {sorted(roles)}",
                endpoint=request.url.path,
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return user

    return _checker


def require_privileged(user: User, roles: set[str], request: Request, db: Session, action: str) -> None:
    if user.role in roles:
        return
    settings = get_settings()
    if not settings.hardened:
        return
    emit_audit(
        "unauthorized_access",
        outcome="denied",
        db=db,
        actor=user.username,
        role=user.role,
        detail=action,
        endpoint=request.url.path,
    )
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
