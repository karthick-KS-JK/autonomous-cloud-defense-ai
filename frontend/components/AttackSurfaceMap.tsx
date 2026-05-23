"use client";

import { Cloud, Database, GitBranch, KeyRound, LockKeyhole, Network, Server } from "lucide-react";
import { severityClass } from "@/lib/format";
import type { AttackNode, AttackSurface } from "@/lib/types";

function IconFor({ kind }: { kind: string }) {
  if (kind.includes("iam")) return <KeyRound className="h-4 w-4" aria-hidden="true" />;
  if (kind.includes("security") || kind.includes("network")) return <Network className="h-4 w-4" aria-hidden="true" />;
  if (kind.includes("storage") || kind.includes("s3") || kind.includes("gcs")) return <Database className="h-4 w-4" aria-hidden="true" />;
  if (kind.includes("secret")) return <LockKeyhole className="h-4 w-4" aria-hidden="true" />;
  if (kind.includes("cloud")) return <Cloud className="h-4 w-4" aria-hidden="true" />;
  return <Server className="h-4 w-4" aria-hidden="true" />;
}

export function AttackSurfaceMap({ surface }: { surface: AttackSurface }) {
  const account = surface.nodes.find((node) => node.kind === "cloud-account") ?? surface.nodes[0];
  const nodes = surface.nodes.filter((node) => node.id !== account?.id).slice(0, 8);

  return (
    <div className="surface min-h-[360px] p-5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="text-xs font-bold uppercase text-neutral-500">Attack surface</p>
          <h2 className="mt-1 text-xl font-bold text-ink">Exposure graph</h2>
        </div>
        <GitBranch className="h-6 w-6 text-teal" aria-hidden="true" />
      </div>

      <div className="mt-5 rounded-lg border border-line bg-[#fbfbf7] p-4">
        <div className="grid gap-4 lg:grid-cols-[230px_1fr]">
          <div className="rounded-lg border border-teal/25 bg-white p-4">
            <p className="text-xs font-bold uppercase text-neutral-500">Cloud boundary</p>
            {account ? (
              <GraphNode node={account} compact={false} />
            ) : (
              <p className="mt-3 text-sm text-neutral-600">No attack surface data yet.</p>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {nodes.map((node) => (
              <GraphNode key={node.id} node={node} compact />
            ))}
            {!nodes.length && (
              <div className="rounded-lg border border-dashed border-line bg-white p-4 text-sm text-neutral-600 sm:col-span-2 xl:col-span-4">
                Run a scan to map identities, public assets, internet-facing services, and secret-based attack paths.
              </div>
            )}
          </div>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {surface.edges.slice(0, 10).map((edge) => (
            <span className="rounded-full border border-line bg-white px-3 py-1 text-xs font-bold text-neutral-600" key={`${edge.source}-${edge.target}-${edge.label}`}>
              {edge.label}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}

function GraphNode({ node, compact }: { node: AttackNode; compact: boolean }) {
  return (
    <div className={`rounded-lg border bg-white p-3 shadow-sm ${compact ? "min-h-[96px]" : "mt-3 min-h-[130px]"}`}>
      <div className="flex items-start gap-3">
        <span className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-full ${severityClass(node.severity)}`}>
          <IconFor kind={node.kind} />
        </span>
        <div className="min-w-0">
          <p className="line-clamp-2 text-sm font-bold text-ink" title={node.label}>
            {node.label}
          </p>
          <p className="mt-1 truncate text-xs uppercase text-neutral-500">{node.kind}</p>
        </div>
      </div>
    </div>
  );
}
