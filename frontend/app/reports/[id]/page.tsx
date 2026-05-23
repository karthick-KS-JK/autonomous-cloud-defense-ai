"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ArrowLeft, FileText, KeyRound, ShieldCheck } from "lucide-react";
import { AttackSurfaceMap } from "@/components/AttackSurfaceMap";
import { SeverityPill } from "@/components/SeverityPill";
import { fetchReport } from "@/lib/api";
import { formatDate } from "@/lib/format";
import type { ReportResponse } from "@/lib/types";

export default function ReportPage() {
  const params = useParams<{ id: string }>();
  const [report, setReport] = useState<ReportResponse | null>(null);

  useEffect(() => {
    void fetchReport(params.id).then(setReport);
  }, [params.id]);

  if (!report) {
    return (
      <main className="flex min-h-screen items-center justify-center p-6">
        <div className="surface p-5 text-ink">Loading report</div>
      </main>
    );
  }

  const summary = report.scan.summary;

  return (
    <main className="mx-auto flex w-full max-w-[1400px] flex-col gap-5 px-4 py-5 sm:px-6 lg:px-8">
      <header className="flex flex-col gap-4 border-b border-line pb-5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <Link className="focus-ring inline-flex items-center gap-2 rounded-lg text-sm font-bold text-teal" href="/">
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Dashboard
          </Link>
          <h1 className="mt-3 text-3xl font-bold text-ink">Cloud Security Report</h1>
          <p className="mono mt-2 text-sm text-neutral-500">{report.scan.id}</p>
        </div>
        <div className="surface grid min-w-[280px] grid-cols-3 divide-x divide-line p-0 text-center">
          <Metric label="Risk" value={report.scan.risk_score} />
          <Metric label="Findings" value={summary?.total_findings ?? report.findings.length + report.secrets.length} />
          <Metric label="Control" value={`${summary?.compliance_score ?? 0}%`} />
        </div>
      </header>

      <section className="grid gap-5 xl:grid-cols-[1fr_420px]">
        <div className="surface p-5">
          <div className="flex items-center gap-3">
            <FileText className="h-6 w-6 text-teal" aria-hidden="true" />
            <h2 className="text-xl font-bold text-ink">Executive summary</h2>
          </div>
          <p className="mt-4 leading-7 text-neutral-700">{report.executive_summary}</p>
          <dl className="mt-5 grid gap-3 text-sm sm:grid-cols-3">
            <div className="rounded-lg border border-line p-3">
              <dt className="text-neutral-500">Started</dt>
              <dd className="mt-1 font-bold text-ink">{formatDate(report.scan.started_at)}</dd>
            </div>
            <div className="rounded-lg border border-line p-3">
              <dt className="text-neutral-500">Completed</dt>
              <dd className="mt-1 font-bold text-ink">{formatDate(report.scan.completed_at)}</dd>
            </div>
            <div className="rounded-lg border border-line p-3">
              <dt className="text-neutral-500">Collector</dt>
              <dd className="mt-1 font-bold text-ink">{summary?.collector_mode ?? "demo"}</dd>
            </div>
          </dl>
        </div>
        <AttackSurfaceMap surface={report.attack_surface} />
      </section>

      <section className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <div className="surface overflow-hidden">
          <div className="border-b border-line p-5">
            <h2 className="text-xl font-bold text-ink">Detailed findings</h2>
          </div>
          <div className="divide-y divide-line">
            {report.findings.map((finding) => (
              <article className="p-5" key={finding.id}>
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <h3 className="text-lg font-bold text-ink">{finding.title}</h3>
                    <p className="mono mt-1 break-all text-sm text-neutral-500">{finding.resource_id}</p>
                  </div>
                  <SeverityPill severity={finding.severity} />
                </div>
                <p className="mt-3 text-neutral-700">{finding.description}</p>
                <div className="mt-4 grid gap-3 lg:grid-cols-2">
                  <div className="rounded-lg border border-line bg-[#fbfbf7] p-4">
                    <p className="text-xs font-bold uppercase text-neutral-500">Remediation</p>
                    <p className="mt-2 text-sm leading-6 text-ink">{finding.ai_remediation || finding.remediation}</p>
                  </div>
                  <div className="rounded-lg border border-line bg-[#fbfbf7] p-4">
                    <p className="text-xs font-bold uppercase text-neutral-500">Evidence</p>
                    <pre className="mono mt-2 max-h-32 overflow-auto whitespace-pre-wrap text-xs text-ink">
                      {JSON.stringify(finding.evidence, null, 2)}
                    </pre>
                  </div>
                </div>
              </article>
            ))}
          </div>
        </div>

        <aside className="grid gap-5 self-start">
          <div className="surface p-5">
            <div className="flex items-center gap-3">
              <KeyRound className="h-6 w-6 text-violet" aria-hidden="true" />
              <h2 className="text-xl font-bold text-ink">Exposed secrets</h2>
            </div>
            <div className="mt-4 grid gap-3">
              {report.secrets.map((secret) => (
                <div className="rounded-lg border border-line p-3" key={secret.id}>
                  <div className="flex items-center justify-between gap-3">
                    <span className="font-bold text-ink">{secret.secret_type}</span>
                    <SeverityPill severity={secret.severity} />
                  </div>
                  <p className="mono mt-2 text-sm text-neutral-600">{secret.masked_value}</p>
                  <p className="mt-2 text-xs text-neutral-500">{secret.source}</p>
                </div>
              ))}
              {!report.secrets.length && <p className="text-sm text-neutral-600">No secrets found in scanned sources.</p>}
            </div>
          </div>

          <div className="surface p-5">
            <div className="flex items-center gap-3">
              <ShieldCheck className="h-6 w-6 text-leaf" aria-hidden="true" />
              <h2 className="text-xl font-bold text-ink">Compliance impact</h2>
            </div>
            <div className="mt-4 grid gap-3">
              {Object.entries(report.compliance).map(([framework, count]) => (
                <div className="flex items-center justify-between rounded-lg border border-line p-3" key={framework}>
                  <span className="font-bold text-ink">{framework}</span>
                  <span className="text-lg font-bold text-ink">{count}</span>
                </div>
              ))}
            </div>
          </div>
        </aside>
      </section>
    </main>
  );
}

function Metric({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="p-4">
      <p className="text-xs font-bold uppercase text-neutral-500">{label}</p>
      <p className="mt-2 text-2xl font-bold text-ink">{value}</p>
    </div>
  );
}

