from fastapi import HTTPException

from app.config import get_settings


def resolve_page_window(limit: int | None, offset: int | None) -> tuple[int | None, int]:
    settings = get_settings()
    start = 0 if offset is None else offset
    if start < 0:
        raise HTTPException(status_code=400, detail="offset must be >= 0")

    if not settings.hardened:
        if limit is None:
            return None, start
        if limit < 1:
            raise HTTPException(status_code=400, detail="limit must be >= 1")
        return limit, start

    page_size = settings.pagination_default_page_size if limit is None else limit
    if page_size < 1 or page_size > settings.pagination_max_page_size:
        raise HTTPException(
            status_code=400,
            detail=f"limit must be between 1 and {settings.pagination_max_page_size}",
        )
    return page_size, start


def apply_page(query, limit: int | None, offset: int):
    query = query.offset(offset)
    if limit is not None:
        query = query.limit(limit)
    return query
