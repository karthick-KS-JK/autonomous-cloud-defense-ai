import { demoDashboard, demoReport } from "@/lib/demo";
import type { DashboardResponse, ReportResponse, Scan, ScanEvent, SystemStatus } from "@/lib/types";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";
const API_KEY = process.env.NEXT_PUBLIC_API_KEY;

async function request<T>(path: string, init?: RequestInit, fallback?: T): Promise<T> {
  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(API_KEY ? { "X-API-Key": API_KEY } : {}),
        ...(init?.headers ?? {})
      },
      cache: "no-store"
    });
    if (!response.ok) {
      throw new Error(`${response.status} ${response.statusText}`);
    }
    return (await response.json()) as T;
  } catch (error) {
    if (fallback !== undefined) {
      return fallback;
    }
    throw error;
  }
}

export function fetchDashboard(): Promise<DashboardResponse> {
  return request<DashboardResponse>("/api/dashboard", undefined, demoDashboard);
}

export function startScan(accountId?: string, seedText?: string): Promise<Scan> {
  return request<Scan>("/api/scans", {
    method: "POST",
    body: JSON.stringify({ account_id: accountId, seed_text: seedText, run_async: true })
  });
}

export function fetchScan(scanId: string): Promise<Scan & { events?: ScanEvent[] }> {
  return request<Scan & { events?: ScanEvent[] }>(`/api/scans/${scanId}`);
}

export function fetchScanEvents(scanId: string): Promise<ScanEvent[]> {
  return request<ScanEvent[]>(`/api/scans/${scanId}/events`, undefined, []);
}

export function fetchSystemStatus(): Promise<SystemStatus> {
  return request<SystemStatus>("/api/system/status", undefined, {
    environment: "local",
    auth_required: false,
    scan_demo_mode: true,
    use_celery: false,
    aws_profile_configured: false,
    azure_subscription_configured: false,
    gcp_project_configured: false,
    supported_live_collectors: ["aws"],
    demo_collectors: ["aws", "azure", "gcp"]
  });
}

export function connectAwsAccount(input: {
  name: string;
  account_id: string;
  role_arn?: string;
  external_id?: string;
}): Promise<unknown> {
  return request("/api/accounts/aws", {
    method: "POST",
    body: JSON.stringify(input)
  });
}

export function fetchReport(scanId: string): Promise<ReportResponse> {
  if (scanId === "scan_demo") {
    return request<ReportResponse>(`/api/reports/${scanId}`, undefined, demoReport);
  }
  return request<ReportResponse>(`/api/reports/${scanId}`, undefined, demoReport);
}
