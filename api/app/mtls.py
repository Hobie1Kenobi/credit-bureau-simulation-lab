from fastapi import HTTPException, Request, status

from app.config import get_settings

CERT_VERIFY_HEADERS = (
    "x-client-cert-verify",
    "x-ssl-client-verify",
)
CERT_DN_HEADERS = (
    "x-client-cert-dn",
    "x-ssl-client-dn",
)
PROXY_HEADER = "x-lab-mtls-proxy"


def _header(request: Request, names: tuple[str, ...]) -> str | None:
    for name in names:
        value = request.headers.get(name)
        if value:
            return value
    return None


def presented_cert_headers(request: Request) -> bool:
    return bool(_header(request, CERT_VERIFY_HEADERS) or _header(request, CERT_DN_HEADERS))


def trusted_mtls_proxy(request: Request) -> bool:
    settings = get_settings()
    token = request.headers.get(PROXY_HEADER)
    return bool(token) and token == settings.mtls_proxy_token


def reject_spoofed_client_cert_headers(request: Request) -> None:
    settings = get_settings()
    if not settings.hardened:
        return
    if presented_cert_headers(request) and not trusted_mtls_proxy(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Untrusted client certificate headers",
        )


def require_verified_mtls(request: Request) -> str:
    settings = get_settings()
    if not settings.hardened:
        return _header(request, CERT_DN_HEADERS) or "baseline-unverified"
    reject_spoofed_client_cert_headers(request)
    if not trusted_mtls_proxy(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified mTLS client certificate required",
        )
    verify = (_header(request, CERT_VERIFY_HEADERS) or "").upper()
    dn = _header(request, CERT_DN_HEADERS) or ""
    if verify != "SUCCESS" or "furnisher.lab.local" not in dn:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Verified mTLS client certificate required",
        )
    return dn
