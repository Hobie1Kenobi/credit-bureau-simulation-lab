from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import get_settings

KID = "lab-rs256-1"


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def key_dir() -> Path:
    settings = get_settings()
    return Path(settings.jwt_key_dir)


def private_key_path() -> Path:
    return key_dir() / "jwt-rs256.key"


def public_key_path() -> Path:
    return key_dir() / "jwt-rs256.pub"


def ensure_rsa_keys() -> tuple[Path, Path]:
    directory = key_dir()
    directory.mkdir(parents=True, exist_ok=True)
    private_path = private_key_path()
    public_path = public_key_path()
    if private_path.is_file() and public_path.is_file():
        return private_path, public_path

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path.write_bytes(private_bytes)
    public_path.write_bytes(public_bytes)
    private_path.chmod(0o600)
    public_path.chmod(0o644)
    clear_key_cache()
    return private_path, public_path


@lru_cache
def load_private_pem() -> str:
    private_path, _ = ensure_rsa_keys()
    return private_path.read_text(encoding="utf-8")


@lru_cache
def load_public_pem() -> str:
    _, public_path = ensure_rsa_keys()
    return public_path.read_text(encoding="utf-8")


def clear_key_cache() -> None:
    load_private_pem.cache_clear()
    load_public_pem.cache_clear()


def jwks_document() -> dict:
    public_key = serialization.load_pem_public_key(load_public_pem().encode("utf-8"))
    numbers = public_key.public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "kid": get_settings().jwt_kid,
                "use": "sig",
                "alg": "RS256",
                "n": _b64url_uint(numbers.n),
                "e": _b64url_uint(numbers.e),
            }
        ]
    }
