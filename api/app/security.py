import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from jose import jwt
from starlette.middleware.base import BaseHTTPMiddleware

from app.audit import emit_audit
from app.config import get_settings
from app.context import bind_request, new_request_id
from app.mtls import presented_cert_headers, trusted_mtls_proxy

_RATE_HITS: dict[str, deque[float]] = defaultdict(deque)

HARDENED_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; frame-ancestors 'none'; base-uri 'self'"
    ),
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Lab-Mode": "hardened",
}


def reset_rate_limiter() -> None:
    _RATE_HITS.clear()


def _actor_from_request(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    token = None
    if header.lower().startswith("bearer "):
        token = header.split(" ", 1)[1].strip()
    elif request.cookies.get("lab_session"):
        token = request.cookies.get("lab_session")
    if not token:
        return None
    try:
        claims = jwt.get_unverified_claims(token)
    except Exception:
        return None
    subject = claims.get("sub")
    return str(subject) if subject is not None else None


class LabSecurityMiddleware(BaseHTTPMiddleware):
    def _allow(self, key: str, limit: int) -> bool:
        now = time.time()
        window = _RATE_HITS[key]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= limit:
            return False
        window.append(now)
        return True

    async def dispatch(self, request: Request, call_next):
        settings = get_settings()
        request_id = request.headers.get("x-request-id") or new_request_id()
        client = request.client.host if request.client else "unknown"
        bind_request(request_id=request_id, client_ip=client, endpoint=request.url.path)
        request.state.request_id = request_id

        if settings.hardened and presented_cert_headers(request) and not trusted_mtls_proxy(request):
            emit_audit(
                "unauthorized_access",
                outcome="denied",
                client_ip=client,
                endpoint=request.url.path,
                request_id=request_id,
                detail="Rejected spoofed client certificate headers",
            )
            response = JSONResponse(
                status_code=403,
                content={"detail": "Untrusted client certificate headers"},
            )
            for key, value in HARDENED_HEADERS.items():
                response.headers[key] = value
            response.headers["X-Request-ID"] = request_id
            return response

        remaining = None
        limit_value = None
        if settings.hardened:
            path = request.url.path
            if path.endswith("/auth/login"):
                limit_value = settings.rate_limit_login_per_minute
                allowed = self._allow(f"login:{client}", limit_value)
            elif path.startswith("/api/"):
                limit_value = settings.rate_limit_api_per_minute
                allowed_ip = self._allow(f"api:{client}", limit_value)
                actor = _actor_from_request(request)
                allowed_actor = True
                if actor:
                    allowed_actor = self._allow(
                        f"actor:{actor}",
                        settings.rate_limit_actor_per_minute,
                    )
                allowed = allowed_ip and allowed_actor
            else:
                allowed = True
            if not allowed:
                emit_audit(
                    "rate_limit_exceeded",
                    outcome="denied",
                    client_ip=client,
                    endpoint=path,
                    request_id=request_id,
                    detail="Per-IP or per-actor rate limit exceeded",
                )
                response = JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded"},
                )
                for key, value in HARDENED_HEADERS.items():
                    response.headers[key] = value
                response.headers["X-Request-ID"] = request_id
                if limit_value is not None:
                    response.headers["X-RateLimit-Limit"] = str(limit_value)
                    response.headers["X-RateLimit-Remaining"] = "0"
                return response
            if path.startswith("/api/") and limit_value is not None:
                remaining = max(limit_value - len(_RATE_HITS.get(f"api:{client}", [])), 0)

        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Lab-Mode"] = "hardened" if settings.hardened else "baseline"
        if settings.hardened:
            for key, value in HARDENED_HEADERS.items():
                response.headers[key] = value
            if limit_value is not None:
                response.headers["X-RateLimit-Limit"] = str(limit_value)
                if remaining is not None:
                    response.headers["X-RateLimit-Remaining"] = str(remaining)
            if "server" in response.headers:
                del response.headers["server"]
        return response
