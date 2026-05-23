import { ShieldAlert } from "lucide-react";

export function RiskGauge({ score }: { score: number }) {
  const clamped = Math.max(0, Math.min(100, score));
  const color = clamped >= 85 ? "#d62828" : clamped >= 65 ? "#f77f00" : clamped >= 35 ? "#5a3e85" : "#2a9d8f";

  return (
    <div className="surface flex h-full min-h-[220px] flex-col justify-between p-5">
      <div className="flex items-center justify-between">
        <div>
          <p className="text-xs font-bold uppercase text-neutral-500">Risk posture</p>
          <h2 className="mt-1 text-2xl font-bold text-ink">Autonomous score</h2>
        </div>
        <ShieldAlert className="h-9 w-9 text-teal" aria-hidden="true" />
      </div>
      <div className="flex items-end gap-5">
        <div className="relative h-32 w-32 shrink-0 rounded-full" style={{ background: `conic-gradient(${color} ${clamped * 3.6}deg, #e8ebe2 0deg)` }}>
          <div className="absolute inset-4 flex items-center justify-center rounded-full bg-panel">
            <span className="text-4xl font-bold text-ink">{clamped}</span>
          </div>
        </div>
        <div className="min-w-0 pb-2">
          <p className="text-sm text-neutral-600">Priority queue is driven by severity, exploitability, internet exposure, and compliance impact.</p>
          <div className="mt-4 h-2 rounded-full bg-[#e8ebe2]">
            <div className="h-2 rounded-full" style={{ width: `${clamped}%`, backgroundColor: color }} />
          </div>
        </div>
      </div>
    </div>
  );
}

