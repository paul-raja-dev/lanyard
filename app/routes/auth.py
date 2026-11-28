import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Application, AppUserRole, RefreshToken, User, get_db
from app.limiter import get_login_email_key, limiter
from app.rbac import resolve_permissions
from app.schemas import (
    MessageResponse,
    RefreshRequest,
    TokenResponse,
    UserLogin,
    UserRegister,
    UserResponse,
)
from app.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    verify_password,
)

settings = get_settings()
router = APIRouter(tags=["Auth"])


def _resolve_user_app_claims(
    db: Session, user: User, client_id: str
) -> tuple[str, list[str]]:
    """Resolve role and permissions for a user in the context of client_id."""
    app_role = (
        db.query(AppUserRole)
        .filter(
            AppUserRole.client_id == client_id,
            AppUserRole.user_id == user.id,
        )
        .first()
    )
    if app_role:
        return app_role.role, resolve_permissions(app_role.role, app_role.permissions)
    return user.role, resolve_permissions(user.role, user.permissions)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
)
@limiter.limit(settings.rate_limit_register)
def register(
    request: Request,
    response: Response,
    data: UserRegister,
    db: Session = Depends(get_db),
):
    if db.query(User).filter(User.email == data.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    user = User(
        email=data.email,
        hashed_password=hash_password(data.password),
        role="user",
        permissions=[],
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------


@router.post("/login", response_model=TokenResponse, summary="Authenticate and get tokens")
@limiter.limit(settings.rate_limit_login)
@limiter.limit(settings.rate_limit_login, key_func=get_login_email_key)
def login(
    request: Request,
    response: Response,
    data: UserLogin,
    db: Session = Depends(get_db),
):
    # 1. Validate client application
    app_record = (
        db.query(Application).filter(Application.client_id == data.client_id).first()
    )
    if not app_record:
        raise HTTPException(status_code=400, detail="Invalid client_id")

    # 2. Validate user credentials
    user = db.query(User).filter(User.email == data.email).first()
    if not user or not verify_password(data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    # 3. Issue tokens — start a new token family
    family_id = str(uuid.uuid4())
    role, permissions = _resolve_user_app_claims(db, user, app_record.client_id)
    access_token = create_access_token(
        user.id,
        user.email,
        app_record.client_id,
        is_admin=user.is_admin,
        role=role,
        permissions=permissions,
    )
    raw_refresh, hashed_refresh = generate_refresh_token()

    db.add(
        RefreshToken(
            token_hash=hashed_refresh,
            user_id=user.id,
            client_id=app_record.client_id,
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.refresh_token_expire_days),
            family_id=family_id,
            parent_hash=None,  # root of the chain
        )
    )
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "Bearer",
        "expires_in": settings.access_token_expire_minutes * 60,
    }


# ---------------------------------------------------------------------------
# Token refresh — with reuse detection
# ---------------------------------------------------------------------------


@router.post("/refresh", response_model=TokenResponse, summary="Rotate refresh token")
@limiter.limit(settings.rate_limit_refresh)
def refresh_tokens(
    request: Request,
    response: Response,
    data: RefreshRequest,
    db: Session = Depends(get_db),
):
    hashed = hash_token(data.refresh_token)
    stored = db.query(RefreshToken).filter(RefreshToken.token_hash == hashed).first()

    # Token doesn't exist at all
    if not stored:
        raise HTTPException(status_code=401, detail="Invalid refresh token")

    # Reuse detected — token exists but is already revoked.
    # This means someone is replaying a used token (possible theft).
    # Nuke the entire family to force logout everywhere for this client.
    if stored.revoked:
        db.query(RefreshToken).filter(
            RefreshToken.family_id == stored.family_id
        ).update({"revoked": True})
        db.commit()
        raise HTTPException(
            status_code=401,
            detail="Security alert: refresh token reuse detected. All sessions for this client have been invalidated.",
        )

    # Normal expiry check
    if stored.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Refresh token expired")

    user = db.query(User).filter(User.id == stored.user_id).first()

    # Rotate: revoke old, issue new — keep the same family
    stored.revoked = True
    role, permissions = _resolve_user_app_claims(db, user, stored.client_id)
    access_token = create_access_token(
        user.id,
        user.email,
        stored.client_id,
        is_admin=user.is_admin,
        role=role,
        permissions=permissions,
    )
    raw_refresh, hashed_refresh = generate_refresh_token()

    db.add(
        RefreshToken(
            token_hash=hashed_refresh,
            user_id=stored.user_id,
            client_id=stored.client_id,
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.refresh_token_expire_days),
            family_id=stored.family_id,   # inherit the family
            parent_hash=stored.token_hash, # chain link for audit
        )
    )
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "Bearer",
        "expires_in": settings.access_token_expire_minutes * 60,
    }


# ---------------------------------------------------------------------------
# Logout — revoke entire family
# ---------------------------------------------------------------------------


@router.post("/logout", response_model=MessageResponse, summary="Revoke a refresh token")
@limiter.limit(settings.rate_limit_logout)
def logout(
    request: Request,
    response: Response,
    data: RefreshRequest,
    db: Session = Depends(get_db),
):
    hashed = hash_token(data.refresh_token)
    stored = db.query(RefreshToken).filter(RefreshToken.token_hash == hashed).first()

    if stored and not stored.revoked:
        # Nuke the whole family so stale tokens in this chain can't be replayed
        db.query(RefreshToken).filter(
            RefreshToken.family_id == stored.family_id
        ).update({"revoked": True})
        db.commit()

    return {"msg": "Logged out successfully"}
