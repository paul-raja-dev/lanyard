from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import Application, AuditLog, User, get_db
from app.dependencies import require_admin
from app.rbac import ROLE_PERMISSIONS
from app.schemas import (
    AdminStatsResponse,
    AdminUserListResponse,
    AuditLogDeleteRequest,
    AuditLogDeleteResponse,
    AuditLogListResponse,
    UserResponse,
    UserRoleUpdate,
)

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
    dependencies=[Depends(require_admin)],
)


@router.get("/stats", response_model=AdminStatsResponse, summary="Get admin dashboard stats")
def get_admin_stats(db: Session = Depends(get_db)):
    """Return high-level counts for the Lanyard admin dashboard."""
    return {
        "total_users": db.query(User).count(),
        "total_apps": db.query(Application).count(),
        "total_logs": db.query(AuditLog).count(),
        "recent_errors": db.query(AuditLog).filter(AuditLog.status_code >= 400).count(),
    }


@router.get("/users", response_model=AdminUserListResponse, summary="List users")
def list_users(
    email: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Return paginated users (optionally filtered by email substring)."""
    query = db.query(User)
    if email:
        query = query.filter(User.email.ilike(f"%{email}%"))

    total = query.count()
    items = (
        query.order_by(User.created_at.desc())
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


@router.get("/logs", response_model=AuditLogListResponse, summary="Get audit logs")
def get_audit_logs(
    method: str | None = Query(default=None),
    path: str | None = Query(default=None),
    status_code: int | None = Query(default=None),
    user_id: str | None = Query(default=None),
    client_ip: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    """Return paginated HTTP request/audit logs with optional filters (Lanyard admin only)."""
    query = db.query(AuditLog)
    if method:
        query = query.filter(AuditLog.method == method.upper())
    if path:
        query = query.filter(AuditLog.path.ilike(f"%{path}%"))
    if status_code is not None:
        query = query.filter(AuditLog.status_code == status_code)
    if user_id:
        query = query.filter(AuditLog.user_id == user_id)
    if client_ip:
        query = query.filter(AuditLog.client_ip == client_ip)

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


@router.post(
    "/logs/bulk-delete",
    response_model=AuditLogDeleteResponse,
    summary="Delete selected audit logs",
)
def bulk_delete_audit_logs(
    data: AuditLogDeleteRequest,
    db: Session = Depends(get_db),
):
    """Delete specific audit log rows by ID (Lanyard admin only)."""
    if not data.ids:
        return {"deleted": 0}
    deleted = (
        db.query(AuditLog)
        .filter(AuditLog.id.in_(data.ids))
        .delete(synchronize_session=False)
    )
    db.commit()
    return {"deleted": deleted}


@router.delete(
    "/logs",
    response_model=AuditLogDeleteResponse,
    summary="Clear all audit logs",
)
def clear_all_audit_logs(db: Session = Depends(get_db)):
    """Delete all audit log rows (Lanyard admin only)."""
    deleted = db.query(AuditLog).delete(synchronize_session=False)
    db.commit()
    return {"deleted": deleted}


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
