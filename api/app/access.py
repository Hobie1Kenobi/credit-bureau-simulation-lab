from fastapi import HTTPException, status

from app.config import get_settings
from app.models import Consumer, User


def assert_consumer_access(user: User, consumer: Consumer) -> None:
    settings = get_settings()
    if user.role in {"admin", "lender"}:
        return
    if user.role == "consumer" and user.consumer_id == consumer.id:
        return
    if not settings.hardened and user.role == "consumer":
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Not authorized to access this consumer record",
    )


def resolve_consumer_id_for_write(user: User, requested_id: int | None) -> int:
    if user.role == "consumer":
        if user.consumer_id is None:
            raise HTTPException(status_code=400, detail="Consumer account is not linked")
        if requested_id is not None and requested_id != user.consumer_id:
            settings = get_settings()
            if settings.hardened:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Consumers may only act on their own file",
                )
            return requested_id
        return user.consumer_id
    if requested_id is None:
        raise HTTPException(status_code=400, detail="consumer_id is required")
    return requested_id
