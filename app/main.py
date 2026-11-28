import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.config import get_settings
from app.database import Application, SessionLocal, User, init_db
from app.dependencies import get_current_user
from app.limiter import limiter
from app.middleware import audit_log_middleware
from app.routes import admin, app_admin, apps, auth
from app.schemas import MeResponse, MessageResponse
from app.security import build_jwks

settings = get_settings()
STATIC_DIR = Path(__file__).resolve().parent / "static"

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)


# ---------------------------------------------------------------------------
# App factory / lifespan
# ---------------------------------------------------------------------------


def _ensure_bootstrap_app() -> None:
    """Ensure the default lanyard-admin client_id exists so UI/admin login works out of the box."""
    db = SessionLocal()
    try:
        exists = (
            db.query(Application)
            .filter(Application.client_id == settings.lanyard_admin_client_id)
            .first()
        )
        if not exists:
            db.add(
                Application(
                    name="Lanyard Admin",
                    client_id=settings.lanyard_admin_client_id,
                )
            )
            db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    _ensure_bootstrap_app()
    yield


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.app_title,
        version=settings.app_version,
        lifespan=lifespan,
    )

    # CORS for external client apps
    if settings.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # Rate limiting
    application.state.limiter = limiter
    application.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    @application.middleware("http")
    async def extract_login_email(request: Request, call_next):
        """Populate request.state.login_email on POST /login for email-keyed rate limiting."""
        if request.method == "POST" and request.url.path == "/login":
            try:
                body = await request.body()
                if body:
                    data = json.loads(body)
                    if isinstance(data, dict) and isinstance(data.get("email"), str):
                        request.state.login_email = data["email"].strip().lower()
            except Exception:
                pass
        return await call_next(request)

    # Audit logging middleware (registered after extract_login_email so it wraps the outer request)
    application.middleware("http")(audit_log_middleware)

    # Routers
    application.include_router(auth.router)
    application.include_router(apps.router)
    application.include_router(app_admin.router)
    application.include_router(admin.router)

    # System / discovery endpoints
    @application.get("/health", response_model=MessageResponse, tags=["System"])
    def health_check():
        return {"msg": "Healthy and connection is good"}

    @application.get("/me", response_model=MeResponse, tags=["Auth"])
    def get_me(current_user: User = Depends(get_current_user)):
        return current_user

    @application.get("/.well-known/jwks.json", tags=["System"])
    def get_jwks():
        return build_jwks()

    # Optional Web UI (controlled by UI_ENABLED)
    if settings.ui_enabled and STATIC_DIR.is_dir():
        application.mount(
            "/static", StaticFiles(directory=str(STATIC_DIR)), name="static"
        )

        @application.get("/", include_in_schema=False)
        def serve_ui():
            return FileResponse(STATIC_DIR / "index.html")

    return application


app = create_app()
