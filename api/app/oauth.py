from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import HTTPException, status
from jose import JWTError, jwt

from app.config import get_settings
from app.keys import load_private_pem, load_public_pem

B2B_CLIENTS = {
    "furnisher.partner": {
        "secret": "FurnisherPartner!2026",
        "name": "Northbridge Synthetic Furnisher",
        "scopes": ("bureau:read", "tradelines:write"),
    },
    "resolver.partner": {
        "secret": "ResolverPartner!2026",
        "name": "Lab Dispute Resolver",
        "scopes": ("bureau:read", "disputes:resolve"),
    },
    "reader.partner": {
        "secret": "ReaderPartner!2026",
        "name": "Lab Bureau Reader",
        "scopes": ("bureau:read",),
    },
}

ALLOWED_SCOPES = {"bureau:read", "tradelines:write", "disputes:resolve"}


def authenticate_client(client_id: str, client_secret: str) -> dict:
    client = B2B_CLIENTS.get(client_id)
    if client is None or client["secret"] != client_secret:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid client credentials")
    return client


def issue_client_token(client_id: str, requested_scope: str | None) -> dict:
    settings = get_settings()
    client = B2B_CLIENTS[client_id]
    allowed = set(client["scopes"])
    if requested_scope:
        requested = {item for item in requested_scope.split() if item}
        unknown = requested - ALLOWED_SCOPES
        if unknown:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported scope")
        if not requested.issubset(allowed):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scope not granted to client")
        scopes = sorted(requested)
    else:
        scopes = sorted(allowed)

    issued = datetime.now(UTC)
    expire = issued + timedelta(minutes=settings.token_ttl_minutes)
    payload = {
        "sub": client_id,
        "client_id": client_id,
        "token_use": "b2b",
        "scope": " ".join(scopes),
        "jti": uuid4().hex,
        "iat": int(issued.timestamp()),
        "exp": expire,
    }
    token = jwt.encode(
        payload,
        load_private_pem(),
        algorithm="RS256",
        headers={"kid": settings.jwt_kid, "typ": "JWT"},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": settings.token_ttl_minutes * 60,
        "scope": " ".join(scopes),
    }


def decode_b2b_token(token: str) -> dict:
    settings = get_settings()
    try:
        header = jwt.get_unverified_header(token)
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc
    if header.get("alg") != "RS256":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    if header.get("kid") and header.get("kid") != settings.jwt_kid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown signing key")
    try:
        payload = jwt.decode(token, load_public_pem(), algorithms=["RS256"])
    except JWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc
    if payload.get("token_use") != "b2b":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    return payload


def token_scopes(payload: dict) -> set[str]:
    raw = payload.get("scope") or ""
    return {item for item in str(raw).split() if item}
