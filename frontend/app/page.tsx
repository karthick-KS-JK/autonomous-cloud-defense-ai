"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Cloud,
  Database,
  FileText,
  KeyRound,
  Play,
  RefreshCw,
  ShieldCheck,
  Siren,
  Workflow
} from "lucide-react";
import { AttackSurfaceMap } from "@/components/AttackSurfaceMap";
import { RiskGauge } from "@/components/RiskGauge";
import { SeverityPill } from "@/components/SeverityPill";
import { connectAwsAccount, fetchDashboard, fetchScan, fetchScanEvents, fetchSystemStatus, startScan } from "@/lib/api";
import { formatDate } from "@/lib/format";
import type { DashboardResponse, Scan, ScanEvent, SystemStatus } from "@/lib/types";

export default function DashboardPage() {
  const [data, setData] = useState<DashboardResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<Scan | null>(null);
  const [scanEvents, setScanEvents] = useState<ScanEvent[]>([]);
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [accountName, setAccountName] = useState("AWS Production Account");
  const [accountId, setAccountId] = useState("123456789012");
  const [roleArn, setRoleArn] = useState("");

  async function load() {
    const [dashboard, status] = await Promise.all([fetchDashboard(), fetchSystemStatus()]);
    setData(dashboard);
    setSystemStatus(status);
  }

  useEffect(() => {
    void load();
  }, []);

  useEffect(() => {
    const latest = data?.latest_scan;
    if (latest && (latest.status === "queued" || latest.status === "running")) {
      setActiveScan(latest);
    }
  }, [data?.latest_scan]);

  useEffect(() => {
    const scanId = activeScan?.id;
    if (!scanId || (activeScan.status !== "queued" && activeScan.status !== "running")) {
      return;
    }

    const poll = async () => {
      const [scan, events] = await Promise.all([fetchScan(scanId), fetchScanEvents(scanId)]);
      setActiveScan(scan);
      setScanEvents(events);
      if (scan.status === "completed" || scan.status === "failed") {
        await load();
        setNotice(scan.status === "completed" ? "Live scan completed. Dashboard and report are updated." : "Scan failed. Review event log for details.");
      }
    };

    void poll();
    const timer = window.setInterval(() => void poll(), 1200);
    return () => window.clearInterval(timer);
  }, [activeScan?.id, activeScan?.status]);

  useEffect(() => {
    const timer = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(timer);
  }, []);

  const summary = data?.latest_scan?.summary;
  const account = data?.accounts[0];
  const isScanning = activeScan?.status === "queued" || activeScan?.status === "running";
  const metrics = useMemo(
    () => [
      { label: "Critical", value: summary?.critical ?? 0, icon: AlertTriangle, color: "text-ember" },
      { label: "Public assets", value: summary?.public_assets ?? 0, icon: Database, color: "text-amber" },
      { label: "Secrets", value: summary?.secrets_detected ?? 0, icon: KeyRound, color: "text-violet" },
      { label: "Compliance", value: `${summary?.compliance_score ?? 0}%`, icon: ShieldCheck, color: "text-leaf" }
    ],
    [summary]
  );

  async function handleScan() {
    setBusy(true);
    setNotice(null);
    try {
      const scan = await startScan(account?.id);
      setActiveScan(scan);
      setScanEvents([]);
      setNotice("Scan queued. Live telemetry is streaming below.");
    } catch {
      setNotice("Backend is offline. Start FastAPI or Docker Compose to run new scans.");
    } finally {
      setBusy(false);
    }
  }

  async function handleConnect(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      await connectAwsAccount({
        name: accountName,
        account_id: accountId,
        role_arn: roleArn || undefined
      });
      await load();
      setNotice("AWS account connection saved.");
    } catch {
      setNotice("Backend is offline. Account details are ready once the API is running.");
    } finally {
      setBusy(false);
    }
  }

  if (!data) {
    return (
      <main className="flex min-h-screen items-center justify-center p-6">
        <div className="surface flex items-center gap-3 p-5 text-ink">
          <RefreshCw className="h-5 w-5 animate-spin text-teal" aria-hidden="true" />
          Loading security console
        </div>
      </main>
    );
  }

  return (
    <main className="mx-auto flex w-full max-w-[1500px] flex-col gap-5 px-4 py-5 sm:px-6 lg:px-8">
      <header className="flex flex-col gap-4 border-b border-line pb-5 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-lg bg-ink text-white">
            <Cloud className="h-7 w-7" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <p className="text-xs font-bold uppercase text-neutral-500">Autonomous Cloud Defense AI</p>
            <h1 className="truncate text-3xl font-bold text-ink">Security Command Center</h1>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {data.latest_scan && (
            <Link
              className="focus-ring inline-flex h-10 items-center gap-2 rounded-lg border border-line bg-white px-4 text-sm font-bold text-ink hover:border-teal"
              href={`/reports/${data.latest_scan.id}`}
            >
              <FileText className="h-4 w-4" aria-hidden="true" />
              Report
            </Link>
          )}
          <button
            className="focus-ring inline-flex h-10 items-center gap-2 rounded-lg border border-line bg-white px-4 text-sm font-bold text-ink hover:border-teal"
            onClick={load}
            type="button"
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            Refresh
          </button>
          <button
            className="focus-ring inline-flex h-10 items-center gap-2 rounded-lg bg-teal px-4 text-sm font-bold text-white hover:bg-[#004b5a] disabled:cursor-not-allowed disabled:opacity-60"
            disabled={busy || isScanning}
            onClick={handleScan}
            type="button"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {isScanning ? "Scanning" : "Run Scan"}
          </button>
        </div>
      </header>

      {notice && <div className="rounded-lg border border-teal/20 bg-teal/10 px-4 py-3 text-sm font-semibold text-teal">{notice}</div>}

      <EnterpriseModeBanner status={systemStatus} collectorMode={summary?.collector_mode} />

      <LiveScanPanel scan={activeScan ?? data.latest_scan} events={scanEvents} />

      <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {metrics.map((metric) => (
          <div className="surface min-h-[124px] p-4" key={metric.label}>
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-sm text-neutral-500">{metric.label}</p>
                <p className="mt-3 text-3xl font-bold text-ink">{metric.value}</p>
              </div>
              <metric.icon className={`h-7 w-7 ${metric.color}`} aria-hidden="true" />
            </div>
          </div>
        ))}
      </section>

      <section className="grid gap-5 xl:grid-cols-[380px_1fr_360px]">
        <RiskGauge score={data.latest_scan?.risk_score ?? 0} />
        <AttackSurfaceMap surface={data.attack_surface} />
        <aside className="surface p-5">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs font-bold uppercase text-neutral-500">Cloud account</p>
              <h2 className="mt-1 text-xl font-bold text-ink">{account?.name ?? "No account"}</h2>
            </div>
            <ShieldCheck className="h-6 w-6 text-leaf" aria-hidden="true" />
          </div>
          <dl className="mt-5 grid gap-3 text-sm">
            <div className="flex justify-between gap-3 border-b border-line pb-3">
              <dt className="text-neutral-500">Provider</dt>
              <dd className="font-bold uppercase text-ink">{account?.provider ?? "aws"}</dd>
            </div>
            <div className="flex justify-between gap-3 border-b border-line pb-3">
              <dt className="text-neutral-500">Account</dt>
              <dd className="mono truncate font-bold text-ink">{account?.account_ref ?? "demo"}</dd>
            </div>
            <div className="flex justify-between gap-3 border-b border-line pb-3">
              <dt className="text-neutral-500">Last scan</dt>
              <dd className="font-bold text-ink">{formatDate(account?.last_scan_at)}</dd>
            </div>
            <div className="flex justify-between gap-3">
              <dt className="text-neutral-500">Collector</dt>
              <dd className="font-bold text-ink">{summary?.collector_mode ?? "demo"}</dd>
            </div>
          </dl>
        </aside>
      </section>

      <section className="grid gap-5 xl:grid-cols-[1fr_380px]">
        <div className="surface overflow-hidden">
          <div className="flex items-center justify-between gap-3 border-b border-line p-5">
            <div>
              <p className="text-xs font-bold uppercase text-neutral-500">Prioritized findings</p>
              <h2 className="mt-1 text-xl font-bold text-ink">Remediation queue</h2>
            </div>
            <Workflow className="h-6 w-6 text-teal" aria-hidden="true" />
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] border-collapse text-left">
              <thead className="bg-[#f0f2eb] text-xs uppercase text-neutral-500">
                <tr>
                  <th className="px-5 py-3">Severity</th>
                  <th className="px-5 py-3">Finding</th>
                  <th className="px-5 py-3">Resource</th>
                  <th className="px-5 py-3">Score</th>
                  <th className="px-5 py-3">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data.top_findings.map((finding) => (
                  <tr key={finding.id} className="align-top">
                    <td className="px-5 py-4">
                      <SeverityPill severity={finding.severity} />
                    </td>
                    <td className="px-5 py-4">
                      <p className="font-bold text-ink">{finding.title}</p>
                      <p className="mt-1 max-w-xl text-sm text-neutral-600">{finding.ai_remediation}</p>
                    </td>
                    <td className="px-5 py-4">
                      <p className="mono max-w-[260px] truncate text-sm text-ink" title={finding.resource_id}>
                        {finding.resource_id}
                      </p>
                      <p className="mt-1 text-xs uppercase text-neutral-500">{finding.category}</p>
                    </td>
                    <td className="px-5 py-4 text-lg font-bold text-ink">{finding.score}</td>
                    <td className="px-5 py-4">
                      <div className="flex max-w-[240px] flex-wrap gap-2">
                        {finding.compliance.slice(0, 3).map((control) => (
                          <span className="rounded-full border border-line px-2 py-1 text-xs font-bold text-neutral-600" key={control}>
                            {control}
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="grid gap-5">
          <form className="surface p-5" onSubmit={handleConnect}>
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="text-xs font-bold uppercase text-neutral-500">AWS connection</p>
                <h2 className="mt-1 text-xl font-bold text-ink">Assume-role setup</h2>
              </div>
              <Cloud className="h-6 w-6 text-teal" aria-hidden="true" />
            </div>
            <div className="mt-5 grid gap-3">
              <label className="grid gap-1 text-sm font-bold text-ink">
                Account name
                <input
                  className="focus-ring h-11 rounded-lg border border-line bg-white px-3 font-normal"
                  onChange={(event) => setAccountName(event.target.value)}
                  value={accountName}
                />
              </label>
              <label className="grid gap-1 text-sm font-bold text-ink">
                AWS account ID
                <input
                  className="focus-ring h-11 rounded-lg border border-line bg-white px-3 font-normal"
                  onChange={(event) => setAccountId(event.target.value)}
                  value={accountId}
                />
              </label>
              <label className="grid gap-1 text-sm font-bold text-ink">
                Role ARN
                <input
                  className="focus-ring h-11 rounded-lg border border-line bg-white px-3 font-normal"
                  onChange={(event) => setRoleArn(event.target.value)}
                  placeholder="arn:aws:iam::123456789012:role/SecurityAuditRole"
                  value={roleArn}
                />
              </label>
              <button
                className="focus-ring inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-ink px-4 text-sm font-bold text-white disabled:opacity-60"
                disabled={busy}
                type="submit"
              >
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                Save Connection
              </button>
            </div>
          </form>

          <div className="surface p-5">
            <p className="text-xs font-bold uppercase text-neutral-500">Scan history</p>
            <div className="mt-4 grid gap-3">
              {(data.recent_scans.length ? data.recent_scans : [data.latest_scan].filter(Boolean)).map((scan) => (
                <Link
                  className="focus-ring rounded-lg border border-line bg-white p-3 hover:border-teal"
                  href={`/reports/${scan!.id}`}
                  key={scan!.id}
                >
                  <div className="flex items-center justify-between gap-3">
                    <span className="mono truncate text-sm font-bold text-ink">{scan!.id}</span>
                    <span className="text-lg font-bold text-ink">{scan!.risk_score}</span>
                  </div>
                  <div className="mt-2 flex items-center justify-between gap-3 text-xs text-neutral-500">
                    <span>{formatDate(scan!.completed_at ?? scan!.started_at)}</span>
                    <span className="font-bold uppercase">{scan!.status}</span>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </div>
      </section>
    </main>
  );
}

function EnterpriseModeBanner({ status, collectorMode }: { status: SystemStatus | null; collectorMode?: string }) {
  const liveAws = collectorMode?.startsWith("aws-live");
  const demo = status?.scan_demo_mode || collectorMode?.startsWith("demo");
  const partial = collectorMode?.includes("partial") || collectorMode?.includes("not-implemented");

  return (
    <section className={`rounded-lg border px-4 py-3 text-sm ${liveAws ? "border-leaf/30 bg-leaf/10 text-[#16635d]" : "border-amber/40 bg-amber/10 text-[#8a4a00]"}`}>
      <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
        <div>
          <span className="font-bold">{liveAws ? "Enterprise live mode" : demo ? "Demo inventory mode" : "Live mode attention"}</span>
          <span className="ml-2">
            {liveAws
              ? "AWS evidence is collected from configured credentials and persisted with audit logs."
              : "The platform workflow is real, but cloud assets are not live until SCAN_DEMO_MODE=false and AWS credentials are configured."}
          </span>
        </div>
        <div className="flex flex-wrap gap-2 text-xs font-bold uppercase">
          <span className="rounded-full border border-current px-2 py-1">collector {collectorMode ?? "unknown"}</span>
          <span className="rounded-full border border-current px-2 py-1">auth {status?.auth_required ? "required" : "local"}</span>
          {partial && <span className="rounded-full border border-current px-2 py-1">partial evidence</span>}
        </div>
      </div>
    </section>
  );
}

function LiveScanPanel({ scan, events }: { scan: Scan | null; events: ScanEvent[] }) {
  if (!scan) return null;
  const progress = Math.max(0, Math.min(100, scan.progress ?? (scan.status === "completed" ? 100 : 0)));
  const live = scan.status === "queued" || scan.status === "running";
  const latestEvents = events.length ? events.slice(-8).reverse() : [];

  return (
    <section className="surface overflow-hidden">
      <div className="grid gap-0 lg:grid-cols-[320px_1fr]">
        <div className="border-b border-line p-5 lg:border-b-0 lg:border-r">
          <div className="flex items-center justify-between gap-3">
            <div>
              <p className="text-xs font-bold uppercase text-neutral-500">Real-time scan ops</p>
              <h2 className="mt-1 text-xl font-bold text-ink">Pipeline telemetry</h2>
            </div>
            {live ? <Activity className="h-6 w-6 animate-pulse text-teal" aria-hidden="true" /> : <ShieldCheck className="h-6 w-6 text-leaf" aria-hidden="true" />}
          </div>
          <div className="mt-5">
            <div className="flex items-center justify-between text-sm">
              <span className="font-bold uppercase text-neutral-500">{scan.status}</span>
              <span className="mono font-bold text-ink">{progress}%</span>
            </div>
            <div className="mt-3 h-3 overflow-hidden rounded-full bg-[#e8ebe2]">
              <div className="h-full rounded-full bg-teal transition-all duration-500" style={{ width: `${progress}%` }} />
            </div>
          </div>
          <div className="mt-5 grid grid-cols-3 gap-2 text-center">
            <MiniStat label="SLA" value={live ? "Live" : "Done"} />
            <MiniStat label="Mode" value={scan.summary?.collector_mode ?? "scanner"} />
            <MiniStat label="Risk" value={scan.risk_score || "-"} />
          </div>
        </div>
        <div className="p-5">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs font-bold uppercase text-neutral-500">Event stream</p>
            <Siren className="h-5 w-5 text-amber" aria-hidden="true" />
          </div>
          <div className="mt-4 grid gap-2">
            {latestEvents.length ? (
              latestEvents.map((event) => (
                <div className="grid gap-2 rounded-lg border border-line bg-white px-3 py-2 sm:grid-cols-[120px_1fr_70px]" key={event.id}>
                  <span className="mono text-xs font-bold uppercase text-teal">{event.phase}</span>
                  <span className="text-sm text-ink">{event.message}</span>
                  <span className="mono text-xs font-bold text-neutral-500 sm:text-right">{event.progress}%</span>
                </div>
              ))
            ) : (
              <div className="rounded-lg border border-dashed border-line px-3 py-6 text-sm text-neutral-600">
                Start a scan to stream collection, detection, AI remediation, and report-writing events here.
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}

function MiniStat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-lg border border-line bg-[#fbfbf7] p-2">
      <p className="text-[11px] font-bold uppercase text-neutral-500">{label}</p>
      <p className="mt-1 truncate text-sm font-bold text-ink">{value}</p>
    </div>
  );
}
