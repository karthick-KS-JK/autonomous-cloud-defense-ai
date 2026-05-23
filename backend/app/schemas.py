from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


CloudProvider = Literal["aws", "azure", "gcp"]
Severity = Literal["critical", "high", "medium", "low", "info"]
ScanStatus = Literal["queued", "running", "completed", "failed"]


class AWSAccountCreate(BaseModel):
    name: str = Field(default="AWS Production Account", min_length=2, max_length=100)
    account_id: str = Field(default="123456789012", min_length=4, max_length=32)
    role_arn: str | None = None
    external_id: str | None = None
    regions: list[str] = Field(default_factory=lambda: ["us-east-1", "us-west-2"])
    tags: dict[str, str] = Field(default_factory=dict)


class CloudAccount(BaseModel):
    id: str
    provider: CloudProvider
    name: str
    account_ref: str
    role_arn: str | None = None
    external_id: str | None = None
    status: str
    created_at: str
    last_scan_at: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanRequest(BaseModel):
    account_id: str | None = None
    provider: CloudProvider = "aws"
    seed_text: str | None = Field(
        default=None,
        description="Optional repository, CI, or IaC text to include in the exposed secret detector.",
    )
    run_async: bool = False


class ScanSummary(BaseModel):
    total_findings: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    risk_score: int
    compliance_score: int
    exposed_services: int
    public_assets: int
    secrets_detected: int
    collector_mode: str
    categories: dict[str, int]


class Scan(BaseModel):
    id: str
    account_id: str
    provider: CloudProvider
    status: ScanStatus
    progress: int
    risk_score: int
    started_at: str
    completed_at: str | None = None
    summary: ScanSummary | None = None


class ScanEvent(BaseModel):
    id: str
    scan_id: str
    phase: str
    message: str
    progress: int
    severity: Severity
    created_at: str


class Finding(BaseModel):
    id: str
    scan_id: str
    provider: CloudProvider
    resource_type: str
    resource_id: str
    title: str
    severity: Severity
    score: int
    category: str
    region: str | None = None
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: str
    ai_remediation: str
    compliance: list[str] = Field(default_factory=list)
    created_at: str


class SecretFinding(BaseModel):
    id: str
    scan_id: str
    source: str
    secret_type: str
    masked_value: str
    severity: Severity
    evidence: str
    created_at: str


class AttackNode(BaseModel):
    id: str
    label: str
    kind: str
    severity: Severity


class AttackEdge(BaseModel):
    source: str
    target: str
    label: str


class AttackSurface(BaseModel):
    nodes: list[AttackNode]
    edges: list[AttackEdge]


class DashboardResponse(BaseModel):
    accounts: list[CloudAccount]
    latest_scan: Scan | None
    recent_scans: list[Scan]
    top_findings: list[Finding]
    attack_surface: AttackSurface
    severity_trend: list[dict[str, Any]]


class IntegrationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    kind: Literal["github-actions", "gitlab-ci", "jenkins", "jira", "slack", "webhook"]
    target: str
    enabled: bool = True
