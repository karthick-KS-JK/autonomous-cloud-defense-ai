import { severityClass } from "@/lib/format";
import type { Severity } from "@/lib/types";

export function SeverityPill({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex h-7 items-center rounded-full px-3 text-xs font-bold uppercase ${severityClass(severity)}`}>
      {severity}
    </span>
  );
}

