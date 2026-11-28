# ---------------------------------------------------------------------------
# Role-Based Access Control (RBAC)
# ---------------------------------------------------------------------------
# RBAC claims ("role" and "permissions") are embedded in JWT access tokens
# so downstream client apps can enforce authorisation statelessly.
# Lanyard-internal endpoint protection continues to use is_admin.

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "user": ["profile:read"],
    "moderator": ["profile:read", "content:moderate"],
    "admin": ["*"],
}


def resolve_permissions(role: str, extra: list[str] | None = None) -> list[str]:
    """Return the merged permission list for a given role and any extra permissions.

    The base set comes from ROLE_PERMISSIONS (defaults to ["profile:read"]
    for unknown roles).  Per-user extras stored in users.permissions are
    appended, deduplicated, and sorted.
    """
    base = ROLE_PERMISSIONS.get(role, ["profile:read"])
    if not extra:
        return base

    merged = list(dict.fromkeys(base + extra))  # deduplicate, preserve order
    return merged
