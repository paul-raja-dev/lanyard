import os
from pathlib import Path
import uuid

# Ensure tests never try to connect to an external PostgreSQL or Redis server
os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["RATE_LIMIT_ENABLED"] = "false"
os.environ["UI_ENABLED"] = "true"

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import database as database_mod
from app import main as main_mod
from app import middleware as middleware_mod
from app.config import get_settings
from app.database import Application, Base, User, get_db
from app.limiter import limiter
from app.security import _load_private_key, hash_password


def _write_rsa_keypair(keys_dir: Path, kid: str) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    (keys_dir / f"{kid}.private.pem").write_bytes(priv_pem)
    (keys_dir / f"{kid}.public.pem").write_bytes(pub_pem)


@pytest.fixture(scope="session")
def test_keys_dir(tmp_path_factory) -> Path:
    keys_dir = tmp_path_factory.mktemp("keys")
    _write_rsa_keypair(keys_dir, "auth-key-1")
    _write_rsa_keypair(keys_dir, "auth-key-2")
    return keys_dir


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch, test_keys_dir):
    """Provide an isolated in-memory SQLite DB, temp RSA keys, and disabled rate limiter."""
    _load_private_key.cache_clear()
    settings = get_settings()
    monkeypatch.setattr(settings, "keys_dir", test_keys_dir)
    monkeypatch.setattr(settings, "active_key_id", "auth-key-1")
    monkeypatch.setattr(settings, "rate_limit_enabled", False)
    monkeypatch.setattr(settings, "audit_log_enabled", True)
    monkeypatch.setattr(settings, "ui_enabled", True)
    monkeypatch.setattr(limiter, "enabled", False)

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    main_mod.app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(database_mod, "engine", engine)
    monkeypatch.setattr(database_mod, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(main_mod, "init_db", lambda: Base.metadata.create_all(bind=engine))
    monkeypatch.setattr(main_mod, "SessionLocal", TestingSessionLocal)
    monkeypatch.setattr(middleware_mod, "SessionLocal", TestingSessionLocal)

    yield TestingSessionLocal

    main_mod.app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture()
def db_session(isolated_env):
    db = isolated_env()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def client():
    with TestClient(main_mod.app) as c:
        yield c


@pytest.fixture()
def bootstrap_app(db_session) -> Application:
    app_rec = (
        db_session.query(Application)
        .filter(Application.client_id == "lanyard-admin")
        .first()
    )
    if not app_rec:
        app_rec = Application(name="Lanyard Admin", client_id="lanyard-admin")
        db_session.add(app_rec)
        db_session.commit()
        db_session.refresh(app_rec)
    return app_rec


@pytest.fixture()
def make_user(db_session):
    def _make_user(
        email: str | None = None,
        password: str = "Password123!",
        is_admin: bool = False,
        role: str = "user",
        permissions: list[str] | None = None,
    ) -> User:
        user = User(
            email=email or f"user_{uuid.uuid4().hex[:8]}@example.com",
            hashed_password=hash_password(password),
            is_admin=is_admin,
            role=role,
            permissions=permissions or [],
        )
        db_session.add(user)
        db_session.commit()
        db_session.refresh(user)
        return user

    return _make_user


@pytest.fixture()
def login_headers(client, bootstrap_app):
    def _login(
        email: str, password: str = "Password123!", client_id: str | None = None
    ) -> dict[str, str]:
        res = client.post(
            "/login",
            json={
                "email": email,
                "password": password,
                "client_id": client_id or bootstrap_app.client_id,
            },
        )
        assert res.status_code == 200, res.text
        token = res.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    return _login
