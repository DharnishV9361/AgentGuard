from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.deps import enforce_auth_rate_limit, get_current_user
from app.core.security import create_access_token, hash_password, verify_password
from app.db.base import get_db
from app.db.models import User
from app.schemas.auth import (
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.security_engine.audit_logger import log_audit_event

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def register_user(payload: UserRegisterRequest, db: Session = Depends(get_db)) -> UserResponse:
    existing = db.execute(
        select(User).where(or_(User.username == payload.username, User.email == payload.email))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered.",
        )

    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role="user",
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    log_audit_event(
        db,
        owner_id=user.id,
        agent_id=None,
        event_type="auth",
        severity="info",
        decision="ALLOW",
        resource=f"user:{user.username}",
        operation="register",
        purpose="account_creation",
        reason="Registered new AgentGuard user account.",
    )
    return UserResponse.model_validate(user)


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
def login(payload: UserLoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.execute(select(User).where(User.username == payload.username)).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.hashed_password):
        log_audit_event(
            db,
            owner_id=user.id if user else None,
            agent_id=None,
            event_type="auth",
            severity="warning",
            decision="DENY",
            resource=f"user:{payload.username}",
            operation="login",
            purpose="authentication",
            reason="Failed login attempt due to invalid credentials.",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated.",
        )

    token = create_access_token(subject=user.username, extra_claims={"role": user.role})
    log_audit_event(
        db,
        owner_id=user.id,
        agent_id=None,
        event_type="auth",
        severity="info",
        decision="ALLOW",
        resource=f"user:{user.username}",
        operation="login",
        purpose="authentication",
        reason="User authenticated and issued JWT session token.",
    )
    return TokenResponse(access_token=token, user=UserResponse.model_validate(user))


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)
