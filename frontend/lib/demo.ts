import type { DashboardResponse, ReportResponse } from "@/lib/types";

export const demoDashboard: DashboardResponse = {
  accounts: [
    {
      id: "acct_demo",
      provider: "aws",
      name: "Demo AWS Production",
      account_ref: "123456789012",
      status: "connected",
      created_at: new Date().toISOString(),
      last_scan_at: new Date().toISOString(),
      metadata: { demo: true }
    }
  ],
  latest_scan: {
    id: "scan_demo",
    account_id: "acct_demo",
    provider: "aws",
    status: "completed",
    progress: 100,
    risk_score: 89,
    started_at: new Date().toISOString(),
    completed_at: new Date().toISOString(),
    summary: {
      total_findings: 10,
      critical: 4,
      high: 3,
      medium: 2,
      low: 1,
      info: 0,
      risk_score: 89,
      compliance_score: 41,
      exposed_services: 2,
      public_assets: 1,
      secrets_detected: 3,
      collector_mode: "offline-ui-demo",
      categories: { iam: 4, storage: 3, network: 1, compliance: 2, secret: 3 }
    }
  },
  recent_scans: [],
  top_findings: [
    {
      id: "find_demo_1",
      scan_id: "scan_demo",
      provider: "aws",
      resource_type: "iam_principal",
      resource_id: "arn:aws:iam::123456789012:user/legacy-ci-user",
      title: "Administrator-level wildcard permission",
      severity: "critical",
      score: 95,
      category: "iam",
      region: null,
      description: "legacy-ci-user can perform unrestricted actions on unrestricted resources.",
      evidence: { policy: "EmergencyAdmin" },
      remediation: "Replace wildcard actions and resources with scoped IAM statements.",
      ai_remediation: "CRITICAL: Replace broad permissions with least-privilege actions and rotate long-lived credentials.",
      compliance: ["CIS-IAM-1.16", "SOC2-CC6.1"],
      created_at: new Date().toISOString()
    }
  ],
  attack_surface: {
    nodes: [
      { id: "account", label: "123456789012", kind: "cloud-account", severity: "info" },
      { id: "iam", label: "legacy-ci-user", kind: "iam", severity: "critical" },
      { id: "bucket", label: "public exports", kind: "s3", severity: "critical" },
      { id: "sg", label: "admin ssh", kind: "security-group", severity: "critical" },
      { id: "secrets", label: "exposed secrets", kind: "secret", severity: "critical" }
    ],
    edges: [
      { source: "account", target: "iam", label: "iam" },
      { source: "account", target: "bucket", label: "storage" },
      { source: "account", target: "sg", label: "network" },
      { source: "secrets", target: "account", label: "credential reuse" }
    ]
  },
  severity_trend: []
};

export const demoReport: ReportResponse = {
  scan: demoDashboard.latest_scan!,
  findings: demoDashboard.top_findings,
  secrets: [
    {
      id: "secret_demo",
      scan_id: "scan_demo",
      source: "github-actions/deploy.yml",
      secret_type: "AWS access key",
      masked_value: "AKIA...MPLE",
      severity: "critical",
      evidence: "Matched AWS access key pattern in github-actions/deploy.yml",
      created_at: new Date().toISOString()
    }
  ],
  executive_summary:
    "Offline UI demo loaded. Start the FastAPI service to view persisted scan reports and run new cloud assessments.",
  compliance: { CIS: 3, SOC2: 1 },
  attack_surface: demoDashboard.attack_surface
};
