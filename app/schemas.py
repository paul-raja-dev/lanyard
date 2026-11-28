from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------


class AppCreate(BaseModel):
    name: str


class UserRegister(BaseModel):
    email: EmailStr
    password: str


class UserLogin(BaseModel):
    email: EmailStr
    password: str
    client_id: str


class RefreshRequest(BaseModel):
    refresh_token: str


# ---------------------------------------------------------------------------
# Response schemas
# ---------------------------------------------------------------------------


class AppResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    client_id: str
    owner_id: str | None = None


class AppUserRoleUpsert(BaseModel):
    role: str
    permissions: list[str] | None = None


class AppUserRoleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    client_id: str
    user_id: str
    role: str
    permissions: list[str]


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: EmailStr
    role: str
    permissions: list[str]


class MeResponse(UserResponse):
    is_admin: bool = False


class AdminUserItem(MeResponse):
    created_at: datetime | None = None


class AdminUserListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AdminUserItem]


class AdminStatsResponse(BaseModel):
    total_users: int
    total_apps: int
    total_logs: int
    recent_errors: int


class UserRoleUpdate(BaseModel):
    role: str
    permissions: list[str] | None = None


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int = 900


class MessageResponse(BaseModel):
    msg: str


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    request_id: str
    method: str
    path: str
    status_code: int
    client_ip: str | None = None
    user_id: str | None = None
    user_agent: str | None = None
    duration_ms: float
    created_at: datetime


class AuditLogListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AuditLogResponse]


class AuditLogDeleteRequest(BaseModel):
    ids: list[str]


class AuditLogDeleteResponse(BaseModel):
    deleted: int
