from __future__ import annotations

import re
from collections import Counter
from typing import Any

from app.scanner.scoring import SEVERITY_SCORES


SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS secret access key", re.compile(r"(?i)aws(.{0,20})?(secret|private)(.{0,20})?['\"]?[:=]\s*['\"]?([A-Za-z0-9/+=]{32,})")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b")),
    ("Azure client secret", re.compile(r"(?i)AZURE_CLIENT_SECRET\s*[:=]\s*[A-Za-z0-9._~+/=-]{12,}")),
    ("Private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def analyze_iam(provider: str, scan_id: str, assets: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for principal in assets.get("iam_principals", []):
        policies = principal.get("policies", [])
        for policy in policies:
            actions = set(policy.get("actions", []))
            resources = set(policy.get("resources", []))
            wildcard_actions = "*" in actions or any(action.endswith(":*") for action in actions)
            wildcard_resources = "*" in resources
            if wildcard_actions and wildcard_resources:
                findings.append(
                    _finding(
                        provider,
                        scan_id,
                        "iam_principal",
                        principal["arn"],
                        "Administrator-level wildcard permission",
                        "critical",
                        "iam",
                        f"{principal['name']} can perform unrestricted actions on unrestricted resources.",
                        {"principal": principal["name"], "policy": policy["name"], "actions": list(actions)},
                        "Replace wildcard actions and resources with scoped IAM statements tied to the workload.",
                        ["CIS-IAM-1.16", "SOC2-CC6.1", "ISO27001-A.9.2.3"],
                    )
                )
            if "iam:PassRole" in actions and wildcard_resources:
                findings.append(
                    _finding(
                        provider,
                        scan_id,
                        "iam_principal",
                        principal["arn"],
                        "PassRole can target any role",
                        "high",
                        "iam",
                        f"{principal['name']} can pass any role, enabling privilege escalation paths.",
                        {"principal": principal["name"], "policy": policy["name"]},
                        "Scope iam:PassRole to approved role ARNs and require condition keys for service boundaries.",
                        ["CIS-IAM-1.22", "MITRE-T1098"],
                    )
                )
        if not principal.get("mfa_enabled") and principal.get("type") in {"user", "service-principal"}:
            findings.append(
                _finding(
                    provider,
                    scan_id,
                    "iam_principal",
                    principal["arn"],
                    "Privileged identity does not enforce MFA",
                    "medium",
                    "iam",
                    f"{principal['name']} lacks MFA enforcement or a conditional access equivalent.",
                    {"principal": principal["name"], "type": principal.get("type")},
                    "Enforce MFA or workload identity federation and disable password-based access where possible.",
                    ["CIS-IAM-1.2", "NIST-AC-2"],
                )
            )
        if principal.get("access_key_age_days", 0) > 90:
            findings.append(
                _finding(
                    provider,
                    scan_id,
                    "iam_credential",
                    principal["arn"],
                    "Long-lived cloud credential exceeds rotation policy",
                    "medium",
                    "iam",
                    f"{principal['name']} has a credential aged {principal['access_key_age_days']} days.",
                    {"age_days": principal["access_key_age_days"]},
                    "Rotate the credential, migrate automation to short-lived federation, and alert on old keys.",
                    ["CIS-IAM-1.4", "SOC2-CC6.6"],
                )
            )
    return findings


def detect_public_storage(provider: str, scan_id: str, assets: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for bucket in assets.get("storage", []):
        if bucket.get("public"):
            findings.append(
                _finding(
                    provider,
                    scan_id,
                    bucket.get("type", "storage"),
                    bucket["name"],
                    "Public cloud storage exposes data",
                    "critical",
                    "storage",
                    f"{bucket['name']} allows public access through ACL or policy status {bucket.get('policy_status')}.",
                    {"public": bucket.get("public"), "policy_status": bucket.get("policy_status")},
                    "Disable public access, move public content behind a CDN with explicit origin controls, and audit objects.",
                    ["CIS-S3-2.1.5", "PCI-DSS-1.3", "GDPR-32"],
                    bucket.get("region"),
                )
            )
        if not bucket.get("encryption"):
            findings.append(
                _finding(
                    provider,
                    scan_id,
                    bucket.get("type", "storage"),
                    bucket["name"],
                    "Storage encryption is disabled",
                    "high",
                    "storage",
                    f"{bucket['name']} does not enforce default server-side encryption.",
                    {"encryption": bucket.get("encryption")},
                    "Enable provider-managed or customer-managed encryption keys and block unencrypted object uploads.",
                    ["CIS-S3-2.1.1", "HIPAA-164.312"],
                    bucket.get("region"),
                )
            )
        if not bucket.get("versioning"):
            findings.append(
                _finding(
                    provider,
                    scan_id,
                    bucket.get("type", "storage"),
                    bucket["name"],
                    "Storage versioning is disabled",
                    "low",
                    "storage",
                    f"{bucket['name']} lacks versioning, reducing recovery options after destructive writes.",
                    {"versioning": bucket.get("versioning")},
                    "Enable versioning and lifecycle policies for retention and recovery objectives.",
                    ["CIS-S3-2.1.3", "SOC2-CC7.4"],
                    bucket.get("region"),
                )
            )
    return findings


def analyze_security_groups(provider: str, scan_id: str, assets: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    critical_ports = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 9200: "Elasticsearch"}
    for group in assets.get("security_groups", []):
        for rule in group.get("ingress", []):
            cidr = rule.get("cidr", "")
            from_port = int(rule.get("from_port") or 0)
            to_port = int(rule.get("to_port") or from_port)
            if cidr in {"0.0.0.0/0", "::/0"}:
                exposed_admin_ports = [port for port in critical_ports if from_port <= port <= to_port]
                if exposed_admin_ports:
                    ports = ", ".join(f"{port}/{critical_ports[port]}" for port in exposed_admin_ports)
                    findings.append(
                        _finding(
                            provider,
                            scan_id,
                            "security_group",
                            group["id"],
                            "Administrative service exposed to the internet",
                            "critical" if any(port in {22, 3389} for port in exposed_admin_ports) else "high",
                            "network",
                            f"{group['name']} exposes {ports} to {cidr}.",
                            {"rule": rule, "attached_to": group.get("attached_to", [])},
                            "Restrict ingress to trusted networks, move admin access behind SSO/VPN, and monitor flow logs.",
                            ["CIS-NET-4.1", "NIST-SC-7", "MITRE-T1190"],
                            group.get("region"),
                        )
                    )
                elif from_port == 0 and to_port >= 65535:
                    findings.append(
                        _finding(
                            provider,
                            scan_id,
                            "security_group",
                            group["id"],
                            "All ports exposed to the internet",
                            "critical",
                            "network",
                            f"{group['name']} permits all TCP/UDP ports from {cidr}.",
                            {"rule": rule},
                            "Replace broad ingress with service-specific ports and approved source ranges.",
                            ["CIS-NET-4.2", "PCI-DSS-1.2"],
                            group.get("region"),
                        )
                    )
    return findings


def detect_exposed_secrets(scan_id: str, assets: dict[str, Any], seed_text: str | None = None) -> list[dict[str, Any]]:
    sources = list(assets.get("code_samples", []))
    if seed_text:
        sources.append({"source": "adhoc-seed-text", "content": seed_text})
    secrets: list[dict[str, Any]] = []
    for source in sources:
        content = source.get("content", "")
        for name, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(0)
                secrets.append(
                    {
                        "scan_id": scan_id,
                        "source": source.get("source", "unknown"),
                        "secret_type": name,
                        "masked_value": _mask(value),
                        "severity": "critical" if name in {"AWS access key", "AWS secret access key", "Private key"} else "high",
                        "evidence": f"Matched {name} pattern in {source.get('source', 'unknown')}",
                    }
                )
    return secrets


def run_compliance_checks(provider: str, scan_id: str, assets: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    logging = assets.get("logging", {})
    if not logging.get("guardduty_enabled"):
        findings.append(
            _finding(
                provider,
                scan_id,
                "threat_detection",
                f"{provider}:threat-detection",
                "Managed threat detection is disabled",
                "medium",
                "compliance",
                "The account does not have a managed threat detection service enabled.",
                {"guardduty_or_equivalent": False},
                "Enable GuardDuty, Defender for Cloud, or Security Command Center and route findings to the SIEM.",
                ["CIS-LOG-3.1", "SOC2-CC7.2"],
            )
        )
    if not logging.get("flow_logs_enabled"):
        findings.append(
            _finding(
                provider,
                scan_id,
                "network_logging",
                f"{provider}:flow-logs",
                "Network flow logging is disabled",
                "medium",
                "compliance",
                "Virtual network traffic metadata is not being retained for investigation.",
                {"flow_logs_enabled": False},
                "Enable VPC/VNet flow logs, retain them in immutable storage, and build anomaly alerts.",
                ["CIS-LOG-3.9", "NIST-AU-12"],
            )
        )
    return findings


def summarize_findings(findings: list[dict[str, Any]], secrets: list[dict[str, Any]], assets: dict[str, Any], risk_score: int) -> dict[str, Any]:
    severity_counts = Counter(finding["severity"] for finding in findings)
    severity_counts.update(secret["severity"] for secret in secrets)
    categories = Counter(finding["category"] for finding in findings)
    categories.update({"secret": len(secrets)})
    return {
        "total_findings": len(findings) + len(secrets),
        "critical": severity_counts["critical"],
        "high": severity_counts["high"],
        "medium": severity_counts["medium"],
        "low": severity_counts["low"],
        "info": severity_counts["info"],
        "risk_score": risk_score,
        "compliance_score": 0,
        "exposed_services": sum(1 for group in assets.get("security_groups", []) for rule in group.get("ingress", []) if rule.get("cidr") == "0.0.0.0/0"),
        "public_assets": sum(1 for item in assets.get("storage", []) if item.get("public")),
        "secrets_detected": len(secrets),
        "collector_mode": assets.get("collector_mode", "demo"),
        "categories": dict(categories),
    }


def build_attack_surface(findings: list[dict[str, Any]], secrets: list[dict[str, Any]], account_ref: str) -> dict[str, Any]:
    nodes = [{"id": "account", "label": account_ref, "kind": "cloud-account", "severity": "info"}]
    edges: list[dict[str, str]] = []
    seen = {"account"}
    for finding in findings[:10]:
        node_id = finding["resource_id"].replace(":", "_").replace("/", "_")[-48:]
        if node_id not in seen:
            nodes.append(
                {
                    "id": node_id,
                    "label": finding["resource_id"].split("/")[-1][-28:],
                    "kind": finding["resource_type"],
                    "severity": finding["severity"],
                }
            )
            seen.add(node_id)
        edges.append({"source": "account", "target": node_id, "label": finding["category"]})
    if secrets:
        nodes.append({"id": "secrets", "label": "exposed secrets", "kind": "secret-store", "severity": "critical"})
        edges.append({"source": "secrets", "target": "account", "label": "credential reuse"})
    return {"nodes": nodes, "edges": edges}


def _finding(
    provider: str,
    scan_id: str,
    resource_type: str,
    resource_id: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    evidence: dict[str, Any],
    remediation: str,
    compliance: list[str],
    region: str | None = None,
) -> dict[str, Any]:
    return {
        "scan_id": scan_id,
        "provider": provider,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "title": title,
        "severity": severity,
        "score": SEVERITY_SCORES[severity],
        "category": category,
        "region": region,
        "description": description,
        "evidence": evidence,
        "remediation": remediation,
        "ai_remediation": "",
        "compliance": compliance,
    }


def _mask(value: str) -> str:
    cleaned = value.strip().strip("\"'")
    if len(cleaned) <= 10:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}...{cleaned[-4:]}"

