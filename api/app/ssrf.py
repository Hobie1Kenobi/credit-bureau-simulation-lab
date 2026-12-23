import ipaddress
from urllib.parse import urlparse

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

ALLOWED_SCHEMES = {"https"}


def _is_blocked_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address in ipaddress.ip_network("169.254.0.0/16")
        or address in ipaddress.ip_network("100.64.0.0/10")
    )


def validate_webhook_url(url: str, *, hardened: bool) -> tuple[bool, str]:
    if not url or not url.strip():
        return False, "URL is required"
    parsed = urlparse(url.strip())
    if not hardened:
        if not parsed.scheme or not (parsed.netloc or parsed.path):
            return False, "URL is missing a scheme or host"
        return True, "baseline mode skips host and IP validation"

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        return False, "Only https webhook URLs are allowed"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "Webhook URL is missing a host"
    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
        return False, "Loopback and metadata hostnames are blocked"
    if _is_blocked_ip(host):
        return False, "Loopback, link-local, private, and metadata IP ranges are blocked"
    if parsed.username or parsed.password:
        return False, "Webhook URLs must not include credentials"
    return True, "URL passed local SSRF validation"
