from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.auth import create_access_token, get_current_user, verify_password
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.schemas import LoginRequest, TokenResponse, UserOut

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, response: Response, db: Session = Depends(get_db)) -> TokenResponse:
    settings = get_settings()
    user = db.query(User).filter(User.username == payload.username).one_or_none()
    if user is None:
        if settings.hardened:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown username")
    if not verify_password(payload.password, user.password_hash):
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
    return TokenResponse(
        access_token=token,
        role=user.role,
        display_name=user.display_name,
        consumer_id=user.consumer_id,
        lab_mode=settings.lab_mode,
    )


@router.post("/logout")
def logout(response: Response) -> dict:
    response.delete_cookie("lab_session", path="/")
    return {"status": "logged_out"}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(user, from_attributes=True)
