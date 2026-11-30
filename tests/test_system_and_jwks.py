from app.config import get_settings
from app.main import create_app
from fastapi.testclient import TestClient


def test_health_check_and_request_id(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"msg": "Healthy and connection is good"}
    assert "x-request-id" in res.headers


def test_jwks_returns_multiple_keys(client):
    res = client.get("/.well-known/jwks.json")
    assert res.status_code == 200
    keys = res.json()["keys"]
    kids = {k["kid"] for k in keys}
    assert {"auth-key-1", "auth-key-2"}.issubset(kids)
    for k in keys:
        assert k["kty"] == "RSA"
        assert k["alg"] == "RS256"
        assert k["use"] == "sig"


def test_ui_enabled_serves_html_and_static_assets(client):
    home = client.get("/")
    assert home.status_code == 200
    assert "Lanyard" in home.text

    for asset in ("/static/styles.css", "/static/api.js", "/static/app.js"):
        r = client.get(asset)
        assert r.status_code == 200, asset


def test_ui_disabled_returns_404_on_root(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "ui_enabled", False)
    headless_app = create_app()
    with TestClient(headless_app) as headless_client:
        assert headless_client.get("/").status_code == 404
