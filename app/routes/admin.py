from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import AuditLog, get_db
from app.dependencies import require_admin
from app.schemas import AuditLogListResponse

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
