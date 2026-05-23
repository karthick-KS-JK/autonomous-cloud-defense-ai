from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from app.config import get_settings


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


class Database:
    def __init__(self, database_url: str | None = None) -> None:
        self.database_url = database_url or get_settings().database_url
        self.is_postgres = self.database_url.startswith(("postgresql://", "postgres://"))

    @contextmanager
    def connect(self):
        if self.is_postgres:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("PostgreSQL requires psycopg. Install backend requirements or use Docker.") from exc
            with psycopg.connect(self.database_url, row_factory=dict_row) as conn:
                yield conn
        else:
            target = self._sqlite_target()
            if isinstance(target, Path):
                target.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(target)
            conn.row_factory = sqlite3.Row
            try:
                yield conn
                conn.commit()
            finally:
                conn.close()

    def _sqlite_target(self) -> str | Path:
        raw = self.database_url.replace("sqlite:///", "", 1)
        if raw == ":memory:":
            return raw
        path = Path(raw)
        if not path.is_absolute():
            path = Path(__file__).resolve().parents[1] / path
        return path

    def _sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.is_postgres else sql

    def execute(
        self,
        sql: str,
        params: Iterable[Any] = (),
        *,
        fetchone: bool = False,
        fetchall: bool = False,
    ) -> Any:
        with self.connect() as conn:
            cur = conn.cursor()
            cur.execute(self._sql(sql), tuple(params))
            if fetchone:
                row = cur.fetchone()
                return dict(row) if row else None
            if fetchall:
                return [dict(row) for row in cur.fetchall()]
            return None

    def init(self) -> None:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS cloud_accounts (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                name TEXT NOT NULL,
                account_ref TEXT NOT NULL,
                role_arn TEXT,
                external_id TEXT,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_scan_at TEXT,
                metadata_json TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                status TEXT NOT NULL,
                progress INTEGER NOT NULL DEFAULT 0,
                risk_score INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                summary_json TEXT,
                FOREIGN KEY(account_id) REFERENCES cloud_accounts(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                score INTEGER NOT NULL,
                category TEXT NOT NULL,
                region TEXT,
                description TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                remediation TEXT NOT NULL,
                ai_remediation TEXT NOT NULL,
                compliance_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS secret_findings (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                source TEXT NOT NULL,
                secret_type TEXT NOT NULL,
                masked_value TEXT NOT NULL,
                severity TEXT NOT NULL,
                evidence TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS scan_events (
                id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                phase TEXT NOT NULL,
                message TEXT NOT NULL,
                progress INTEGER NOT NULL,
                severity TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(scan_id) REFERENCES scans(id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS integrations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                actor TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT,
                ip_address TEXT,
                metadata_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_scans_account ON scans(account_id)",
            "CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)",
            "CREATE INDEX IF NOT EXISTS idx_scan_events_scan ON scan_events(scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at)",
        ]
        with self.connect() as conn:
            cur = conn.cursor()
            for statement in statements:
                cur.execute(statement)
        self._migrate()

    def _migrate(self) -> None:
        if self.is_postgres:
            self.execute("ALTER TABLE scans ADD COLUMN IF NOT EXISTS progress INTEGER NOT NULL DEFAULT 0")
            return

        columns = self.execute("PRAGMA table_info(scans)", fetchall=True)
        if not any(column["name"] == "progress" for column in columns):
            self.execute("ALTER TABLE scans ADD COLUMN progress INTEGER NOT NULL DEFAULT 0")

    def create_account(self, data: dict[str, Any]) -> dict[str, Any]:
        account = {
            "id": new_id("acct"),
            "provider": data["provider"],
            "name": data["name"],
            "account_ref": data["account_ref"],
            "role_arn": data.get("role_arn"),
            "external_id": data.get("external_id"),
            "status": data.get("status", "connected"),
            "created_at": utcnow(),
            "last_scan_at": None,
            "metadata": data.get("metadata", {}),
        }
        self.execute(
            """
            INSERT INTO cloud_accounts
            (id, provider, name, account_ref, role_arn, external_id, status, created_at, last_scan_at, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                account["id"],
                account["provider"],
                account["name"],
                account["account_ref"],
                account["role_arn"],
                account["external_id"],
                account["status"],
                account["created_at"],
                account["last_scan_at"],
                json.dumps(account["metadata"]),
            ),
        )
        return account

    def list_accounts(self) -> list[dict[str, Any]]:
        rows = self.execute("SELECT * FROM cloud_accounts ORDER BY created_at DESC", fetchall=True)
        return [self._decode_account(row) for row in rows]

    def get_account(self, account_id: str) -> dict[str, Any] | None:
        row = self.execute("SELECT * FROM cloud_accounts WHERE id = ?", (account_id,), fetchone=True)
        return self._decode_account(row) if row else None

    def mark_account_scanned(self, account_id: str) -> None:
        self.execute("UPDATE cloud_accounts SET last_scan_at = ? WHERE id = ?", (utcnow(), account_id))

    def create_scan(self, account_id: str, provider: str) -> dict[str, Any]:
        scan = {
            "id": new_id("scan"),
            "account_id": account_id,
            "provider": provider,
            "status": "queued",
            "progress": 0,
            "risk_score": 0,
            "started_at": utcnow(),
            "completed_at": None,
            "summary": None,
        }
        self.execute(
            """
            INSERT INTO scans (id, account_id, provider, status, progress, risk_score, started_at, completed_at, summary_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan["id"],
                scan["account_id"],
                scan["provider"],
                scan["status"],
                scan["progress"],
                scan["risk_score"],
                scan["started_at"],
                scan["completed_at"],
                None,
            ),
        )
        self.add_scan_event(scan["id"], "queued", "Scan accepted by orchestration layer.", 0, "info")
        return scan

    def update_scan(self, scan_id: str, **fields: Any) -> None:
        allowed = {
            "status": "status",
            "progress": "progress",
            "risk_score": "risk_score",
            "completed_at": "completed_at",
            "summary": "summary_json",
        }
        sets: list[str] = []
        values: list[Any] = []
        for key, value in fields.items():
            column = allowed[key]
            sets.append(f"{column} = ?")
            values.append(json.dumps(value) if key == "summary" else value)
        values.append(scan_id)
        self.execute(f"UPDATE scans SET {', '.join(sets)} WHERE id = ?", values)

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        row = self.execute("SELECT * FROM scans WHERE id = ?", (scan_id,), fetchone=True)
        return self._decode_scan(row) if row else None

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,), fetchall=True)
        return [self._decode_scan(row) for row in rows]

    def save_finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        finding = {**finding, "id": new_id("find"), "created_at": utcnow()}
        self.execute(
            """
            INSERT INTO findings
            (id, scan_id, provider, resource_type, resource_id, title, severity, score, category, region,
             description, evidence_json, remediation, ai_remediation, compliance_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding["id"],
                finding["scan_id"],
                finding["provider"],
                finding["resource_type"],
                finding["resource_id"],
                finding["title"],
                finding["severity"],
                finding["score"],
                finding["category"],
                finding.get("region"),
                finding["description"],
                json.dumps(finding.get("evidence", {})),
                finding["remediation"],
                finding["ai_remediation"],
                json.dumps(finding.get("compliance", [])),
                finding["created_at"],
            ),
        )
        return finding

    def list_findings(self, scan_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if scan_id:
            rows = self.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY score DESC, created_at DESC LIMIT ?",
                (scan_id, limit),
                fetchall=True,
            )
        else:
            rows = self.execute(
                "SELECT * FROM findings ORDER BY score DESC, created_at DESC LIMIT ?",
                (limit,),
                fetchall=True,
            )
        return [self._decode_finding(row) for row in rows]

    def save_secret(self, secret: dict[str, Any]) -> dict[str, Any]:
        secret = {**secret, "id": new_id("secret"), "created_at": utcnow()}
        self.execute(
            """
            INSERT INTO secret_findings
            (id, scan_id, source, secret_type, masked_value, severity, evidence, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                secret["id"],
                secret["scan_id"],
                secret["source"],
                secret["secret_type"],
                secret["masked_value"],
                secret["severity"],
                secret["evidence"],
                secret["created_at"],
            ),
        )
        return secret

    def list_secrets(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self.execute(
            "SELECT * FROM secret_findings WHERE scan_id = ? ORDER BY created_at DESC",
            (scan_id,),
            fetchall=True,
        )
        return rows

    def add_scan_event(
        self,
        scan_id: str,
        phase: str,
        message: str,
        progress: int,
        severity: str = "info",
    ) -> dict[str, Any]:
        event = {
            "id": new_id("event"),
            "scan_id": scan_id,
            "phase": phase,
            "message": message,
            "progress": progress,
            "severity": severity,
            "created_at": utcnow(),
        }
        self.execute(
            """
            INSERT INTO scan_events (id, scan_id, phase, message, progress, severity, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["id"],
                event["scan_id"],
                event["phase"],
                event["message"],
                event["progress"],
                event["severity"],
                event["created_at"],
            ),
        )
        return event

    def list_scan_events(self, scan_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.execute(
            "SELECT * FROM scan_events WHERE scan_id = ? ORDER BY created_at ASC LIMIT ?",
            (scan_id, limit),
            fetchall=True,
        )
        return rows

    def create_integration(self, data: dict[str, Any]) -> dict[str, Any]:
        integration = {
            "id": new_id("int"),
            "name": data["name"],
            "kind": data["kind"],
            "target": data["target"],
            "enabled": bool(data["enabled"]),
            "created_at": utcnow(),
        }
        self.execute(
            "INSERT INTO integrations (id, name, kind, target, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                integration["id"],
                integration["name"],
                integration["kind"],
                integration["target"],
                1 if integration["enabled"] else 0,
                integration["created_at"],
            ),
        )
        return integration

    def add_audit_log(
        self,
        *,
        actor: str,
        role: str,
        action: str,
        target_type: str,
        target_id: str | None = None,
        ip_address: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        log = {
            "id": new_id("audit"),
            "actor": actor,
            "role": role,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "ip_address": ip_address,
            "metadata": metadata or {},
            "created_at": utcnow(),
        }
        self.execute(
            """
            INSERT INTO audit_logs
            (id, actor, role, action, target_type, target_id, ip_address, metadata_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log["id"],
                log["actor"],
                log["role"],
                log["action"],
                log["target_type"],
                log["target_id"],
                log["ip_address"],
                json.dumps(log["metadata"]),
                log["created_at"],
            ),
        )
        return log

    def list_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.execute(
            "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
            (limit,),
            fetchall=True,
        )
        return [
            {
                "id": row["id"],
                "actor": row["actor"],
                "role": row["role"],
                "action": row["action"],
                "target_type": row["target_type"],
                "target_id": row["target_id"],
                "ip_address": row["ip_address"],
                "metadata": json.loads(row["metadata_json"] or "{}"),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def _decode_account(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "provider": row["provider"],
            "name": row["name"],
            "account_ref": row["account_ref"],
            "role_arn": row["role_arn"],
            "external_id": row["external_id"],
            "status": row["status"],
            "created_at": row["created_at"],
            "last_scan_at": row["last_scan_at"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
        }

    def _decode_scan(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "account_id": row["account_id"],
            "provider": row["provider"],
            "status": row["status"],
            "progress": row.get("progress", 0),
            "risk_score": row["risk_score"],
            "started_at": row["started_at"],
            "completed_at": row["completed_at"],
            "summary": json.loads(row["summary_json"]) if row["summary_json"] else None,
        }

    def _decode_finding(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "provider": row["provider"],
            "resource_type": row["resource_type"],
            "resource_id": row["resource_id"],
            "title": row["title"],
            "severity": row["severity"],
            "score": row["score"],
            "category": row["category"],
            "region": row["region"],
            "description": row["description"],
            "evidence": json.loads(row["evidence_json"] or "{}"),
            "remediation": row["remediation"],
            "ai_remediation": row["ai_remediation"],
            "compliance": json.loads(row["compliance_json"] or "[]"),
            "created_at": row["created_at"],
        }


db = Database()
