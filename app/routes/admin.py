from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import AuditLog, User, get_db
from app.dependencies import require_admin
from app.rbac import ROLE_PERMISSIONS, resolve_permissions
from app.schemas import AuditLogListResponse, UserResponse, UserRoleUpdate

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
    dependencies=[Depends(require_admin)],
)


@router.get("/logs", response_model=AuditLogListResponse, summary="Get audit logs")
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Return paginated HTTP request/audit logs (Lanyard admin only)."""
    query = db.query(AuditLog)
    total = query.count()
    items = (
        query.order_by(AuditLog.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items,
    }


@router.patch(
    "/users/{user_id}/role",
    response_model=UserResponse,
    summary="Update a user's role and permissions",
)
def update_user_role(
    user_id: str,
    data: UserRoleUpdate,
    db: Session = Depends(get_db),
):
    """Assign a role (and optional extra permissions) to a user (Lanyard admin only).

    - ``role`` must be one of the known roles: user, moderator, admin.
    - ``permissions`` is an optional list of extra per-user permissions on top
      of what the role already grants. Omit or pass ``null`` to clear extras.
    - The updated claims take effect on the user's next login or token refresh.
    """
    known_roles = list(ROLE_PERMISSIONS.keys())
    if data.role not in known_roles:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unknown role '{data.role}'. Valid roles: {known_roles}",
        )

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    user.role = data.role
    user.permissions = data.permissions or []
    db.commit()
    db.refresh(user)
    return user
