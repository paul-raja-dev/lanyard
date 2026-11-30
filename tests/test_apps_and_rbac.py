from app.security import decode_access_token


def test_create_and_list_apps_requires_auth_and_scopes_to_owner(
    client, make_user, login_headers
):
    assert client.post("/apps", json={"name": "NoAuth"}).status_code == 401

    owner = make_user(email="owner@example.com")
    other = make_user(email="other@example.com")

    owner_headers = login_headers(owner.email)
    other_headers = login_headers(other.email)

    created = client.post("/apps", json={"name": "My SaaS"}, headers=owner_headers)
    assert created.status_code == 201
    app_data = created.json()
    assert app_data["owner_id"] == owner.id

    owner_apps = client.get("/apps", headers=owner_headers).json()
    assert [a["client_id"] for a in owner_apps] == [app_data["client_id"]]

    other_apps = client.get("/apps", headers=other_headers).json()
    assert other_apps == []


def test_per_app_rbac_ownership_and_jwt_resolution(
    client, make_user, login_headers, bootstrap_app
):
    owner = make_user(email="appowner@example.com")
    stranger = make_user(email="stranger@example.com")
    target = make_user(email="target@example.com", role="user")

    owner_headers = login_headers(owner.email)
    stranger_headers = login_headers(stranger.email)

    cid = client.post(
        "/apps", json={"name": "Owned App"}, headers=owner_headers
    ).json()["client_id"]

    # Non-owner gets 403
    r_403 = client.patch(
        f"/apps/{cid}/users/{target.id}/role",
        json={"role": "moderator"},
        headers=stranger_headers,
    )
    assert r_403.status_code == 403

    # Unknown role returns 422
    r_422 = client.patch(
        f"/apps/{cid}/users/{target.id}/role",
        json={"role": "superwizard"},
        headers=owner_headers,
    )
    assert r_422.status_code == 422

    # Owner assigns moderator + content:flag
    r_ok = client.patch(
        f"/apps/{cid}/users/{target.id}/role",
        json={"role": "moderator", "permissions": ["content:flag"]},
        headers=owner_headers,
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["role"] == "moderator"

    # List per-app roles
    listed = client.get(f"/apps/{cid}/users", headers=owner_headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1

    # Target logs into Owned App -> per-app claims
    login_app = client.post(
        "/login",
        json={"email": target.email, "password": "Password123!", "client_id": cid},
    ).json()
    claims_app = decode_access_token(login_app["access_token"])
    assert claims_app["role"] == "moderator"
    assert claims_app["permissions"] == [
        "profile:read",
        "content:moderate",
        "content:flag",
    ]

    # Target refreshes -> preserves per-app claims
    ref_app = client.post(
        "/refresh", json={"refresh_token": login_app["refresh_token"]}
    ).json()
    ref_claims = decode_access_token(ref_app["access_token"])
    assert ref_claims["role"] == "moderator"

    # Target logs into bootstrap app -> falls back to global role
    login_boot = client.post(
        "/login",
        json={
            "email": target.email,
            "password": "Password123!",
            "client_id": bootstrap_app.client_id,
        },
    ).json()
    claims_boot = decode_access_token(login_boot["access_token"])
    assert claims_boot["role"] == "user"
    assert claims_boot["permissions"] == ["profile:read"]

    # Owner deletes override -> next login reverts to global role
    r_del = client.delete(
        f"/apps/{cid}/users/{target.id}/role", headers=owner_headers
    )
    assert r_del.status_code == 204

    login_after = client.post(
        "/login",
        json={"email": target.email, "password": "Password123!", "client_id": cid},
    ).json()
    assert decode_access_token(login_after["access_token"])["role"] == "user"
