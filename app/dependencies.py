import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database import Application, User, get_db
from app.security import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


def _extract_user_from_token(
    credentials: HTTPAuthorizationCredentials | None,
    db: Session,
) -> User:
    """Shared logic: decode Bearer JWT and load User from DB."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header",
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
        )

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    return user


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Verify RS256 Bearer JWT and return the authenticated User."""
    return _extract_user_from_token(credentials, db)


def require_admin(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Verify RS256 Bearer JWT and confirm the user is an active Lanyard admin."""
    user = _extract_user_from_token(credentials, db)
    if not user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Lanyard admin access required",
        )
    return user


def require_app_owner(
    client_id: str,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> tuple[User, Application]:
    """Verify RS256 Bearer JWT and confirm the caller owns the app or is a Lanyard admin."""
    user = _extract_user_from_token(credentials, db)
    app_record = (
        db.query(Application).filter(Application.client_id == client_id).first()
    )
    if not app_record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )
    if not user.is_admin and app_record.owner_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not own this application",
        )
    return user, app_record

