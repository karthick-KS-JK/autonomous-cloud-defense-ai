from __future__ import annotations

from time import sleep

from app.ai.recommender import RecommendationEngine
from app.database import Database, utcnow
from app.scanner.collectors import CloudCollector
from app.scanner.rules import (
    analyze_iam,
    analyze_security_groups,
    build_attack_surface,
    detect_exposed_secrets,
    detect_public_storage,
    run_compliance_checks,
    summarize_findings,
)
from app.scanner.scoring import aggregate_risk, compliance_score


def execute_scan(database: Database, scan_id: str, account: dict, seed_text: str | None = None, realtime: bool = True) -> dict:
    _stage(database, scan_id, "initializing", "Preparing isolated scanner workspace.", 4, realtime=realtime)
    database.update_scan(scan_id, status="running", progress=6)
    recommender = RecommendationEngine()
    try:
        _stage(database, scan_id, "collecting", f"Collecting {account['provider'].upper()} IAM, storage, network, and logging inventory.", 14, realtime=realtime)
        assets = CloudCollector().collect(account)
        provider = account["provider"]

        _stage(database, scan_id, "iam-analysis", "Analyzing identities, wildcard permissions, pass-role paths, MFA, and key age.", 28, realtime=realtime)
        findings = []
        findings.extend(analyze_iam(provider, scan_id, assets))

        _stage(database, scan_id, "storage-analysis", "Checking public storage, encryption, object versioning, and access policies.", 42, realtime=realtime)
        findings.extend(detect_public_storage(provider, scan_id, assets))

        _stage(database, scan_id, "network-analysis", "Evaluating internet-facing security groups, firewall rules, and administrative ports.", 56, realtime=realtime)
        findings.extend(analyze_security_groups(provider, scan_id, assets))

        _stage(database, scan_id, "compliance", "Mapping failed controls to CIS, SOC 2, NIST, PCI DSS, GDPR, and HIPAA evidence.", 68, realtime=realtime)
        findings.extend(run_compliance_checks(provider, scan_id, assets))

        _stage(database, scan_id, "secret-detection", "Scanning CI, IaC, and supplied code text for exposed credentials.", 76, realtime=realtime)
        secrets = detect_exposed_secrets(scan_id, assets, seed_text)

        _stage(database, scan_id, "ai-remediation", f"Generating remediation playbooks for {len(findings)} findings.", 84, realtime=realtime)
        for finding in findings:
            finding["ai_remediation"] = recommender.recommend(finding)
            database.save_finding(finding)
            if finding["severity"] in {"critical", "high"}:
                database.add_scan_event(
                    scan_id,
                    "finding",
                    f"{finding['severity'].upper()} finding: {finding['title']} on {finding['resource_id']}",
                    88,
                    finding["severity"],
                )
        for secret in secrets:
            database.save_secret(secret)
            database.add_scan_event(
                scan_id,
                "secret",
                f"{secret['severity'].upper()} secret detected in {secret['source']} ({secret['secret_type']}).",
                90,
                secret["severity"],
            )

        _stage(database, scan_id, "scoring", "Calculating exploitability-weighted risk score and attack surface graph.", 93, realtime=realtime)
        risk = aggregate_risk(findings, secrets)
        summary = summarize_findings(findings, secrets, assets, risk)
        summary["compliance_score"] = compliance_score(findings)
        summary["attack_surface"] = build_attack_surface(findings, secrets, account["account_ref"])

        _stage(database, scan_id, "reporting", "Persisting normalized report, compliance evidence, and dashboard aggregates.", 98, realtime=realtime)
        database.update_scan(
            scan_id,
            status="completed",
            progress=100,
            risk_score=risk,
            completed_at=utcnow(),
            summary=summary,
        )
        database.add_scan_event(
            scan_id,
            "completed",
            f"Scan completed with risk score {risk} and {summary['total_findings']} findings.",
            100,
            "high" if risk >= 70 else "info",
        )
        database.mark_account_scanned(account["id"])
        return database.get_scan(scan_id) or {}
    except Exception as exc:
        database.update_scan(
            scan_id,
            status="failed",
            progress=100,
            completed_at=utcnow(),
            summary={
                "total_findings": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0,
                "risk_score": 0,
                "compliance_score": 0,
                "exposed_services": 0,
                "public_assets": 0,
                "secrets_detected": 0,
                "collector_mode": "failed",
                "categories": {},
                "error": str(exc),
            },
        )
        database.add_scan_event(scan_id, "failed", f"Scan failed: {exc}", 100, "critical")
        raise


def _stage(
    database: Database,
    scan_id: str,
    phase: str,
    message: str,
    progress: int,
    *,
    realtime: bool,
) -> None:
    database.update_scan(scan_id, progress=progress)
    database.add_scan_event(scan_id, phase, message, progress, "info")
    if realtime:
        sleep(0.45)
