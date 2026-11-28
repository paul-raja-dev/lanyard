from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.database import Application, AppUserRole, User, get_db
from app.dependencies import require_app_owner
from app.rbac import ROLE_PERMISSIONS
from app.schemas import AppUserRoleResponse, AppUserRoleUpsert

router = APIRouter(prefix="/apps/{client_id}", tags=["App Management"])


@router.patch(
    "/users/{user_id}/role",
    response_model=AppUserRoleResponse,
    summary="Assign or update a user's role in an application",
)
def upsert_app_user_role(
    client_id: str,
    user_id: str,
    data: AppUserRoleUpsert,
    owner_and_app: tuple[User, Application] = Depends(require_app_owner),
    db: Session = Depends(get_db),
):
    """Assign or update a user's per-app role and extra permissions (app owner or Lanyard admin)."""
    known_roles = list(ROLE_PERMISSIONS.keys())
    if data.role not in known_roles:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unknown role '{data.role}'. Valid roles: {known_roles}",
        )

    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    app_role = (
        db.query(AppUserRole)
        .filter(
            AppUserRole.client_id == client_id,
            AppUserRole.user_id == user_id,
        )
        .first()
    )
    if app_role:
        app_role.role = data.role
        app_role.permissions = data.permissions or []
    else:
        app_role = AppUserRole(
            client_id=client_id,
            user_id=user_id,
            role=data.role,
            permissions=data.permissions or [],
        )
        db.add(app_role)

    db.commit()
    db.refresh(app_role)
    return app_role


@router.delete(
    "/users/{user_id}/role",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove a user's per-app role override",
)
def remove_app_user_role(
    client_id: str,
    user_id: str,
    owner_and_app: tuple[User, Application] = Depends(require_app_owner),
    db: Session = Depends(get_db),
):
    """Delete a user's per-app role override so they revert to their global role."""
    app_role = (
        db.query(AppUserRole)
        .filter(
            AppUserRole.client_id == client_id,
            AppUserRole.user_id == user_id,
        )
        .first()
    )
    if not app_role:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Per-app role assignment not found",
        )

    db.delete(app_role)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/users",
    response_model=list[AppUserRoleResponse],
    summary="List per-app role assignments",
)
def list_app_user_roles(
    client_id: str,
    owner_and_app: tuple[User, Application] = Depends(require_app_owner),
    db: Session = Depends(get_db),
):
    """List all per-app role assignments for this application."""
    return (
        db.query(AppUserRole)
        .filter(AppUserRole.client_id == client_id)
        .all()
    )
