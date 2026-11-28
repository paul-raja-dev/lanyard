import secrets

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import Application, User, get_db
from app.dependencies import get_current_user
from app.limiter import limiter
from app.schemas import AppCreate, AppResponse

settings = get_settings()
router = APIRouter(prefix="/apps", tags=["Applications"])


@router.get("", response_model=list[AppResponse], summary="List applications")
def list_applications(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List applications owned by the caller (or all applications for Lanyard admins)."""
    query = db.query(Application)
    if not current_user.is_admin:
        query = query.filter(Application.owner_id == current_user.id)
    return query.order_by(Application.name.asc()).all()


@router.post("", response_model=AppResponse, status_code=201)
@limiter.limit(settings.rate_limit_apps)
def create_application(
    request: Request,
    response: Response,
    data: AppCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Register a new client application owned by the authenticated user."""
    client_id = f"client_{secrets.token_urlsafe(12)}"
    app = Application(
        name=data.name,
        client_id=client_id,
        owner_id=current_user.id,
    )
    db.add(app)
    db.commit()
    db.refresh(app)
    return app
