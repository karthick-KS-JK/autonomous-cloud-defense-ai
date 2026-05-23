from __future__ import annotations

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database import db
from app.scanner.engine import execute_scan
from app.schemas import AWSAccountCreate, DashboardResponse, IntegrationCreate, ScanRequest
from app.security import Actor, current_actor, require_admin

settings = get_settings()
app = FastAPI(title=settings.app_name, version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup() -> None:
    db.init()
    if settings.seed_demo_on_startup:
        ensure_demo_seed()


def ensure_demo_seed() -> None:
    accounts = db.list_accounts()
    if not accounts:
        account = db.create_account(
            {
                "provider": "aws",
                "name": "Demo AWS Production",
                "account_ref": "123456789012",
                "role_arn": None,
                "external_id": None,
                "metadata": {"regions": ["us-east-1", "us-west-2"], "demo": True},
            }
        )
        scan = db.create_scan(account["id"], account["provider"])
        execute_scan(db, scan["id"], account, realtime=False)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name, "environment": settings.environment}


@app.post("/api/accounts/aws")
def connect_aws_account(payload: AWSAccountCreate, actor: Actor = Depends(current_actor)) -> dict:
    require_admin(actor)
    account = db.create_account(
        {
            "provider": "aws",
            "name": payload.name,
            "account_ref": payload.account_id,
            "role_arn": payload.role_arn,
            "external_id": payload.external_id,
            "metadata": {"regions": payload.regions, "tags": payload.tags},
        }
    )
    _audit(actor, "cloud_account.connect", "cloud_account", account["id"], {"provider": "aws", "account_ref": payload.account_id})
    return account


@app.get("/api/accounts")
def list_accounts(actor: Actor = Depends(current_actor)) -> list[dict]:
    _audit(actor, "cloud_account.list", "cloud_account")
    return db.list_accounts()


@app.post("/api/scans")
def create_scan(payload: ScanRequest, background_tasks: BackgroundTasks, actor: Actor = Depends(current_actor)) -> dict:
    account = _resolve_account(payload.account_id, payload.provider)
    scan = db.create_scan(account["id"], account["provider"])
    _audit(
        actor,
        "scan.create",
        "scan",
        scan["id"],
        {"provider": account["provider"], "account_id": account["id"], "run_async": payload.run_async},
    )

    if settings.use_celery or payload.run_async:
        dispatched = _try_dispatch_celery(scan["id"], account["id"], payload.seed_text)
        if not dispatched:
            background_tasks.add_task(execute_scan, db, scan["id"], account, payload.seed_text, True)
        return db.get_scan(scan["id"]) or scan

    return execute_scan(db, scan["id"], account, payload.seed_text, realtime=False)


@app.get("/api/scans")
def list_scans(limit: int = 20, actor: Actor = Depends(current_actor)) -> list[dict]:
    _audit(actor, "scan.list", "scan", metadata={"limit": limit})
    return db.list_scans(limit)


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str, actor: Actor = Depends(current_actor)) -> dict:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan["findings"] = db.list_findings(scan_id)
    scan["secrets"] = db.list_secrets(scan_id)
    scan["events"] = db.list_scan_events(scan_id)
    _audit(actor, "scan.read", "scan", scan_id)
    return scan


@app.get("/api/scans/{scan_id}/events")
def get_scan_events(scan_id: str, actor: Actor = Depends(current_actor)) -> list[dict]:
    if not db.get_scan(scan_id):
        raise HTTPException(status_code=404, detail="Scan not found")
    _audit(actor, "scan.events.read", "scan", scan_id)
    return db.list_scan_events(scan_id)


@app.get("/api/reports/{scan_id}")
def get_report(scan_id: str, actor: Actor = Depends(current_actor)) -> dict:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Report not found")
    findings = db.list_findings(scan_id)
    secrets = db.list_secrets(scan_id)
    _audit(actor, "report.read", "scan", scan_id)
    return {
        "scan": scan,
        "findings": findings,
        "secrets": secrets,
        "executive_summary": _executive_summary(scan, findings, secrets),
        "compliance": _compliance_rollup(findings),
        "attack_surface": (scan.get("summary") or {}).get("attack_surface", {"nodes": [], "edges": []}),
    }


@app.get("/api/dashboard", response_model=DashboardResponse)
def dashboard(actor: Actor = Depends(current_actor)) -> dict:
    accounts = db.list_accounts()
    scans = db.list_scans(8)
    latest = scans[0] if scans else None
    top_findings = db.list_findings(latest["id"], 8) if latest else []
    attack_surface = (latest.get("summary") or {}).get("attack_surface", {"nodes": [], "edges": []}) if latest else {"nodes": [], "edges": []}
    _audit(actor, "dashboard.read", "dashboard")
    return {
        "accounts": accounts,
        "latest_scan": latest,
        "recent_scans": scans,
        "top_findings": top_findings,
        "attack_surface": attack_surface,
        "severity_trend": _severity_trend(scans),
    }


@app.get("/api/attack-surface/{scan_id}")
def attack_surface(scan_id: str, actor: Actor = Depends(current_actor)) -> dict:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    _audit(actor, "attack_surface.read", "scan", scan_id)
    return (scan.get("summary") or {}).get("attack_surface", {"nodes": [], "edges": []})


@app.get("/api/compliance/controls")
def compliance_controls(actor: Actor = Depends(current_actor)) -> list[dict[str, str]]:
    _audit(actor, "compliance.controls.read", "compliance")
    return [
        {"id": "CIS-IAM-1.16", "framework": "CIS", "control": "Avoid administrative wildcard policies"},
        {"id": "CIS-S3-2.1.5", "framework": "CIS", "control": "Block public storage access"},
        {"id": "SOC2-CC7.2", "framework": "SOC 2", "control": "Monitor anomalous security events"},
        {"id": "PCI-DSS-1.3", "framework": "PCI DSS", "control": "Restrict public network exposure"},
        {"id": "NIST-SC-7", "framework": "NIST", "control": "Boundary protection for network services"},
    ]


@app.post("/api/integrations/devsecops")
def create_devsecops_integration(payload: IntegrationCreate, actor: Actor = Depends(current_actor)) -> dict:
    require_admin(actor)
    integration = db.create_integration(payload.model_dump())
    _audit(actor, "integration.create", "integration", integration["id"], {"kind": payload.kind})
    return integration


@app.get("/api/audit-logs")
def list_audit_logs(limit: int = 100, actor: Actor = Depends(current_actor)) -> list[dict]:
    require_admin(actor)
    _audit(actor, "audit_log.read", "audit_log", metadata={"limit": limit})
    return db.list_audit_logs(limit)


@app.get("/api/system/status")
def system_status(actor: Actor = Depends(current_actor)) -> dict:
    _audit(actor, "system.status.read", "system")
    return {
        "environment": settings.environment,
        "auth_required": settings.auth_required,
        "scan_demo_mode": settings.scan_demo_mode,
        "use_celery": settings.use_celery,
        "aws_profile_configured": bool(settings.aws_profile),
        "azure_subscription_configured": bool(settings.azure_subscription_id),
        "gcp_project_configured": bool(settings.gcp_project_id),
        "supported_live_collectors": ["aws"],
        "demo_collectors": ["azure", "gcp"] if settings.scan_demo_mode else [],
    }


def _resolve_account(account_id: str | None, provider: str) -> dict:
    if account_id:
        account = db.get_account(account_id)
        if not account:
            raise HTTPException(status_code=404, detail="Cloud account not found")
        return account
    accounts = [account for account in db.list_accounts() if account["provider"] == provider]
    if accounts:
        return accounts[0]
    return db.create_account(
        {
            "provider": provider,
            "name": f"Demo {provider.upper()} Account",
            "account_ref": f"{provider}-demo",
            "metadata": {"demo": True},
        }
    )


def _try_dispatch_celery(scan_id: str, account_id: str, seed_text: str | None) -> bool:
    try:
        from app.tasks import celery_app, run_cloud_scan

        if celery_app is None:
            return False
        run_cloud_scan.delay(scan_id, account_id, seed_text)
        return True
    except Exception:
        return False


def _executive_summary(scan: dict, findings: list[dict], secrets: list[dict]) -> str:
    summary = scan.get("summary") or {}
    return (
        f"Scan {scan['id']} completed with risk score {scan['risk_score']} and "
        f"{summary.get('total_findings', len(findings) + len(secrets))} findings. "
        f"Immediate focus should be critical IAM, public storage, exposed administration ports, and secret rotation."
    )


def _compliance_rollup(findings: list[dict]) -> dict[str, int]:
    rollup: dict[str, int] = {}
    for finding in findings:
        for control in finding.get("compliance", []):
            framework = control.split("-")[0]
            rollup[framework] = rollup.get(framework, 0) + 1
    return rollup


def _severity_trend(scans: list[dict]) -> list[dict]:
    trend = []
    for scan in reversed(scans):
        summary = scan.get("summary") or {}
        trend.append(
            {
                "scan_id": scan["id"],
                "date": scan["started_at"][:10],
                "critical": summary.get("critical", 0),
                "high": summary.get("high", 0),
                "medium": summary.get("medium", 0),
                "risk_score": scan["risk_score"],
            }
        )
    return trend


def _audit(
    actor: Actor,
    action: str,
    target_type: str,
    target_id: str | None = None,
    metadata: dict | None = None,
) -> None:
    try:
        db.add_audit_log(
            actor=actor.subject,
            role=actor.role,
            action=action,
            target_type=target_type,
            target_id=target_id,
            ip_address=actor.ip_address,
            metadata=metadata,
        )
    except Exception:
        pass
