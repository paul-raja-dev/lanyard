import jwt

from app.security import decode_access_token


def test_register_creates_non_admin_user_and_rejects_duplicate(client):
    res = client.post(
        "/register",
        json={"email": "alice@example.com", "password": "Password123!"},
    )
    assert res.status_code == 201
    body = res.json()
    assert body["email"] == "alice@example.com"
    assert body["role"] == "user"
    assert body["permissions"] == []

    dup = client.post(
        "/register",
        json={"email": "alice@example.com", "password": "Password123!"},
    )
    assert dup.status_code == 400


def test_password_validation_blocks_too_short_too_long_and_weak(client, bootstrap_app):
    # Too short (1 char)
    short = client.post("/register", json={"email": "p1@example.com", "password": "a"})
    assert short.status_code == 422

    # Too long (100,000 chars -> Argon2 CPU-DoS risk)
    huge = client.post(
        "/register",
        json={"email": "p2@example.com", "password": "A1" * 50000},
    )
    assert huge.status_code == 422

    # Weak (letters only, no digit)
    no_digit = client.post(
        "/register", json={"email": "p3@example.com", "password": "onlyletters"}
    )
    assert no_digit.status_code == 422

    # Weak (digits only, no letter)
    no_letter = client.post(
        "/register", json={"email": "p4@example.com", "password": "12345678"}
    )
    assert no_letter.status_code == 422

    # Login also rejects >128 char password before touching Argon2
    huge_login = client.post(
        "/login",
        json={
            "email": "p1@example.com",
            "password": "x" * 100000,
            "client_id": bootstrap_app.client_id,
        },
    )
    assert huge_login.status_code == 422


def test_login_issues_rs256_jwt_with_rbac_claims(client, make_user, bootstrap_app):
    user = make_user(email="bob@example.com", role="user")

    res = client.post(
        "/login",
        json={
            "email": "bob@example.com",
            "password": "Password123!",
            "client_id": bootstrap_app.client_id,
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["token_type"] == "Bearer"

    header = jwt.get_unverified_header(data["access_token"])
    assert header["kid"] == "auth-key-1"

    claims = decode_access_token(data["access_token"])
    assert claims["sub"] == user.id
    assert claims["email"] == "bob@example.com"
    assert claims["aud"] == bootstrap_app.client_id
    assert claims["is_admin"] is False
    assert claims["role"] == "user"
    assert claims["permissions"] == ["profile:read"]


def test_login_rejects_invalid_client_or_password(client, make_user, bootstrap_app):
    make_user(email="carol@example.com")

    bad_client = client.post(
        "/login",
        json={"email": "carol@example.com", "password": "Password123!", "client_id": "nope"},
    )
    assert bad_client.status_code == 400

    bad_pw = client.post(
        "/login",
        json={
            "email": "carol@example.com",
            "password": "WrongPassword!",
            "client_id": bootstrap_app.client_id,
        },
    )
    assert bad_pw.status_code == 401


def test_me_requires_auth_and_returns_profile(client, make_user, login_headers):
    assert client.get("/me").status_code == 401

    user = make_user(email="me@example.com", is_admin=True, role="admin")
    headers = login_headers(user.email)
    res = client.get("/me", headers=headers)
    assert res.status_code == 200
    assert res.json()["id"] == user.id
    assert res.json()["is_admin"] is True


def test_refresh_rotation_and_reuse_detection(client, make_user, bootstrap_app):
    make_user(email="rot@example.com")
    login_res = client.post(
        "/login",
        json={
            "email": "rot@example.com",
            "password": "Password123!",
            "client_id": bootstrap_app.client_id,
        },
    )
    rt1 = login_res.json()["refresh_token"]

    # Rotate RT-1 -> RT-2
    ref_res = client.post("/refresh", json={"refresh_token": rt1})
    assert ref_res.status_code == 200
    rt2 = ref_res.json()["refresh_token"]
    assert rt2 != rt1

    # Replaying RT-1 triggers reuse detection and wipes the family
    replay = client.post("/refresh", json={"refresh_token": rt1})
    assert replay.status_code == 401
    assert "reuse detected" in replay.json()["detail"].lower()

    # RT-2 is now also invalid
    after_wipe = client.post("/refresh", json={"refresh_token": rt2})
    assert after_wipe.status_code == 401


def test_logout_revokes_entire_family(client, make_user, bootstrap_app):
    make_user(email="out@example.com")
    rt = client.post(
        "/login",
        json={
            "email": "out@example.com",
            "password": "Password123!",
            "client_id": bootstrap_app.client_id,
        },
    ).json()["refresh_token"]

    out_res = client.post("/logout", json={"refresh_token": rt})
    assert out_res.status_code == 200

    assert client.post("/refresh", json={"refresh_token": rt}).status_code == 401
