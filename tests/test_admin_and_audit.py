from app.database import AuditLog


def test_admin_endpoints_reject_non_admin(client, make_user, login_headers):
    normal = make_user(email="norm@example.com", is_admin=False)
    headers = login_headers(normal.email)

    assert client.get("/admin/stats", headers=headers).status_code == 403
    assert client.get("/admin/users", headers=headers).status_code == 403
    assert client.get("/admin/logs", headers=headers).status_code == 403
    assert (
        client.patch(
            f"/admin/users/{normal.id}/role",
            json={"role": "admin"},
            headers=headers,
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/admin/logs/bulk-delete", json={"ids": ["abc"]}, headers=headers
        ).status_code
        == 403
    )
    assert client.delete("/admin/logs", headers=headers).status_code == 403


def test_admin_stats_users_and_global_role_update(client, make_user, login_headers):
    admin = make_user(email="adm@example.com", is_admin=True, role="admin")
    target = make_user(email="findme@example.com", role="user")
    headers = login_headers(admin.email)

    stats = client.get("/admin/stats", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["total_users"] >= 2

    users = client.get("/admin/users?email=findme", headers=headers)
    assert users.status_code == 200
    assert users.json()["total"] == 1
    assert users.json()["items"][0]["id"] == target.id

    patched = client.patch(
        f"/admin/users/{target.id}/role",
        json={"role": "moderator", "permissions": ["extra:perm"]},
        headers=headers,
    )
    assert patched.status_code == 200
    assert patched.json()["role"] == "moderator"
    assert patched.json()["permissions"] == ["extra:perm"]


def test_audit_logs_excludes_static_and_supports_filter_bulk_delete_and_clear(
    client, db_session, make_user, login_headers
):
    admin = make_user(email="logadm@example.com", is_admin=True, role="admin")
    headers = login_headers(admin.email)

    # UI / static / health requests must not be persisted to audit_logs
    before_count = db_session.query(AuditLog).count()
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    after_static_count = db_session.query(AuditLog).count()
    assert after_static_count == before_count

    # Trigger an API call that IS persisted
    assert client.get("/me", headers=headers).status_code == 200

    # Filter logs for GET /me
    filtered = client.get(
        f"/admin/logs?method=GET&path=/me&status_code=200&user_id={admin.id}",
        headers=headers,
    )
    assert filtered.status_code == 200
    items = filtered.json()["items"]
    assert len(items) >= 1
    assert all(i["method"] == "GET" and i["path"] == "/me" for i in items)

    # Bulk-delete selected IDs
    del_ids = [items[0]["id"]]
    bulk = client.post(
        "/admin/logs/bulk-delete", json={"ids": del_ids}, headers=headers
    )
    assert bulk.status_code == 200
    assert bulk.json()["deleted"] == 1

    # Clear all logs
    cleared = client.delete("/admin/logs", headers=headers)
    assert cleared.status_code == 200
    assert cleared.json()["deleted"] >= 1
