import time
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import get_settings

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
    "X-Lab-Mode": "hardened",
}


def reset_rate_limiter() -> None:
    _RATE_HITS.clear()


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
        if settings.hardened:
            client = request.client.host if request.client else "unknown"
            path = request.url.path
            if path.endswith("/auth/login"):
                allowed = self._allow(f"login:{client}", settings.rate_limit_login_per_minute)
            elif path.startswith("/api/"):
                allowed = self._allow(f"api:{client}", settings.rate_limit_api_per_minute)
            else:
                allowed = True
            if not allowed:
                response = JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded"},
                )
                for key, value in HARDENED_HEADERS.items():
                    response.headers[key] = value
                return response

        response = await call_next(request)
        response.headers["X-Lab-Mode"] = "hardened" if settings.hardened else "baseline"
        if settings.hardened:
            for key, value in HARDENED_HEADERS.items():
                response.headers[key] = value
            if "server" in response.headers:
                del response.headers["server"]
        return response
