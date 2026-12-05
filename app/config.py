from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # --- Application ---
    app_title: str = "Lanyard Auth Service"
    app_version: str = "0.2.0"

    # --- Database ---
    database_url: str = "postgresql+psycopg2://user:password@localhost:5432/lanyard"

    @field_validator("database_url", mode="before")
    @classmethod
    def normalize_database_url(cls, v: str) -> str:
        """Normalize Railway/Heroku postgres:// URLs for SQLAlchemy 2.x."""
        if isinstance(v, str) and v.startswith("postgres://"):
            return v.replace("postgres://", "postgresql+psycopg2://", 1)
        return v

    # --- JWT & Key Rotation ---
    issuer: str = "http://localhost:8000"
    active_key_id: str = "auth-key-1"
    keys_dir: Path = Path("keys")
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7

    # Legacy single-key fallback paths (used only if keys_dir has no matching key)
    private_key_path: Path = Path("private.pem")
    public_key_path: Path = Path("public.pem")

    # --- Rate Limiting / Redis ---
    rate_limit_enabled: bool = True
    redis_url: str = "redis://localhost:6379/0"
    rate_limit_login: str = "10/minute"
    rate_limit_register: str = "5/minute"
    rate_limit_refresh: str = "30/minute"
    rate_limit_logout: str = "20/minute"
    rate_limit_apps: str = "5/minute"

    # --- Logging & Admin ---
    audit_log_enabled: bool = True
    audit_log_exclude_paths: list[str] = ["/health"]
    log_level: str = "INFO"
    lanyard_admin_client_id: str = "lanyard-admin"

    # --- Web UI & CORS ---
    ui_enabled: bool = True
    cors_origins: list[str] = ["*"]

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


@lru_cache
def get_settings() -> Settings:
    return Settings()
