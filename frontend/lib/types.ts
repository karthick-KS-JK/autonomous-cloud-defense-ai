export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type CloudProvider = "aws" | "azure" | "gcp";

export type CloudAccount = {
  id: string;
  provider: CloudProvider;
  name: string;
  account_ref: string;
  role_arn?: string | null;
  external_id?: string | null;
  status: string;
  created_at: string;
  last_scan_at?: string | null;
  metadata: Record<string, unknown>;
};

export type ScanSummary = {
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  risk_score: number;
  compliance_score: number;
  exposed_services: number;
  public_assets: number;
  secrets_detected: number;
  collector_mode: string;
  categories: Record<string, number>;
  attack_surface?: AttackSurface;
};

export type Scan = {
  id: string;
  account_id: string;
  provider: CloudProvider;
  status: "queued" | "running" | "completed" | "failed";
  progress: number;
  risk_score: number;
  started_at: string;
  completed_at?: string | null;
  summary?: ScanSummary | null;
};

export type ScanEvent = {
  id: string;
  scan_id: string;
  phase: string;
  message: string;
  progress: number;
  severity: Severity;
  created_at: string;
};

export type Finding = {
  id: string;
  scan_id: string;
  provider: CloudProvider;
  resource_type: string;
  resource_id: string;
  title: string;
  severity: Severity;
  score: number;
  category: string;
  region?: string | null;
  description: string;
  evidence: Record<string, unknown>;
  remediation: string;
  ai_remediation: string;
  compliance: string[];
  created_at: string;
};

export type SecretFinding = {
  id: string;
  scan_id: string;
  source: string;
  secret_type: string;
  masked_value: string;
  severity: Severity;
  evidence: string;
  created_at: string;
};

export type AttackNode = {
  id: string;
  label: string;
  kind: string;
  severity: Severity;
};

export type AttackEdge = {
  source: string;
  target: string;
  label: string;
};

export type AttackSurface = {
  nodes: AttackNode[];
  edges: AttackEdge[];
};

export type DashboardResponse = {
  accounts: CloudAccount[];
  latest_scan: Scan | null;
  recent_scans: Scan[];
  top_findings: Finding[];
  attack_surface: AttackSurface;
  severity_trend: Array<Record<string, number | string>>;
};

export type SystemStatus = {
  environment: string;
  auth_required: boolean;
  scan_demo_mode: boolean;
  use_celery: boolean;
  aws_profile_configured: boolean;
  azure_subscription_configured: boolean;
  gcp_project_configured: boolean;
  supported_live_collectors: string[];
  demo_collectors: string[];
};

export type ReportResponse = {
  scan: Scan;
  findings: Finding[];
  secrets: SecretFinding[];
  executive_summary: string;
  compliance: Record<string, number>;
  attack_surface: AttackSurface;
};
