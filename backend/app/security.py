from __future__ import annotations

from dataclasses import dataclass

from fastapi import Header, HTTPException, Request

from app.config import get_settings


@dataclass(frozen=True)
class Actor:
    subject: str
    role: str
    auth_mode: str
    ip_address: str | None


def current_actor(
    request: Request,
    x_api_key: str | None = Header(default=None),
    x_actor: str | None = Header(default=None),
) -> Actor:
    settings = get_settings()
    client_ip = request.client.host if request.client else None

    if not settings.auth_required:
        return Actor(subject=x_actor or "local-dev", role="admin", auth_mode="disabled", ip_address=client_ip)

    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")

    if x_api_key in settings.admin_api_key_set:
        return Actor(subject=x_actor or "api-admin", role="admin", auth_mode="api-key", ip_address=client_ip)

    if x_api_key in settings.valid_api_keys:
        return Actor(subject=x_actor or "api-user", role="analyst", auth_mode="api-key", ip_address=client_ip)

    raise HTTPException(status_code=403, detail="Invalid API key")


def require_admin(actor: Actor) -> Actor:
    if actor.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return actor
