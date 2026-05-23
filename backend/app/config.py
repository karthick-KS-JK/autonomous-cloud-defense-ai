from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = os.getenv("APP_NAME", "Autonomous Cloud Defense AI")
    environment: str = os.getenv("ENVIRONMENT", "local")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./data/clouddefense.db")
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    celery_broker_url: str = os.getenv("CELERY_BROKER_URL", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    celery_result_backend: str = os.getenv("CELERY_RESULT_BACKEND", os.getenv("REDIS_URL", "redis://localhost:6379/0"))
    allowed_origins: str = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001")
    scan_demo_mode: bool = _bool_env("SCAN_DEMO_MODE", True)
    seed_demo_on_startup: bool = _bool_env("SEED_DEMO_ON_STARTUP", True)
    use_celery: bool = _bool_env("USE_CELERY", False)
    openai_api_key: str | None = os.getenv("OPENAI_API_KEY")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")
    anthropic_api_key: str | None = os.getenv("ANTHROPIC_API_KEY")
    anthropic_model: str = os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-latest")
    aws_profile: str | None = os.getenv("AWS_PROFILE")
    azure_subscription_id: str | None = os.getenv("AZURE_SUBSCRIPTION_ID")
    gcp_project_id: str | None = os.getenv("GCP_PROJECT_ID")
    auth_required: bool = _bool_env("AUTH_REQUIRED", False)
    api_keys: str = os.getenv("API_KEYS", "")
    admin_api_keys: str = os.getenv("ADMIN_API_KEYS", "")
    audit_log_retention_days: int = int(os.getenv("AUDIT_LOG_RETENTION_DAYS", "365"))

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def valid_api_keys(self) -> set[str]:
        return {key.strip() for key in self.api_keys.split(",") if key.strip()} | self.admin_api_key_set

    @property
    def admin_api_key_set(self) -> set[str]:
        return {key.strip() for key in self.admin_api_keys.split(",") if key.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
