from __future__ import annotations

from app.config import get_settings
from app.database import Database
from app.scanner.engine import execute_scan

settings = get_settings()

try:
    from celery import Celery

    celery_app = Celery(
        "autonomous_cloud_defense_ai",
        broker=settings.celery_broker_url,
        backend=settings.celery_result_backend,
    )
except Exception:
    celery_app = None


if celery_app:

    @celery_app.task(name="cloud_scan.run")
    def run_cloud_scan(scan_id: str, account_id: str, seed_text: str | None = None) -> dict:
        database = Database()
        account = database.get_account(account_id)
        if account is None:
            raise ValueError(f"Account {account_id} not found")
        return execute_scan(database, scan_id, account, seed_text, realtime=True)

else:

    def run_cloud_scan(scan_id: str, account_id: str, seed_text: str | None = None) -> dict:
        database = Database()
        account = database.get_account(account_id)
        if account is None:
            raise ValueError(f"Account {account_id} not found")
        return execute_scan(database, scan_id, account, seed_text, realtime=True)
