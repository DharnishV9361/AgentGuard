"""FastAPI dependencies for authentication, authorization, and rate limiting."""

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import client_rate_key, decode_access_token, rate_limiter
from app.db.base import get_db
from app.db.models import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def enforce_auth_rate_limit(request: Request) -> None:
    settings = get_settings()
    rate_limiter.check(
        client_rate_key(request, "auth"),
        limit=settings.RATE_LIMIT_AUTH_PER_MINUTE,
        window_seconds=60,
    )


def enforce_api_rate_limit(request: Request) -> None:
    settings = get_settings()
    rate_limiter.check(
        client_rate_key(request, "api"),
        limit=settings.RATE_LIMIT_API_PER_MINUTE,
        window_seconds=60,
    )


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    payload = decode_access_token(token)
    username = payload.get("sub")
    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or missing.",
        )
    return user
