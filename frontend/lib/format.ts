import clsx from "clsx";
import type { Severity } from "@/lib/types";

export function formatDate(value?: string | null) {
  if (!value) return "Not scanned";
  return new Intl.DateTimeFormat("en", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  }).format(new Date(value));
}

export function severityClass(severity: Severity) {
  return clsx(
    "border",
    severity === "critical" && "border-ember/30 bg-ember/10 text-ember",
    severity === "high" && "border-amber/40 bg-amber/10 text-[#9a4d00]",
    severity === "medium" && "border-violet/30 bg-violet/10 text-violet",
    severity === "low" && "border-leaf/30 bg-leaf/10 text-[#16635d]",
    severity === "info" && "border-teal/25 bg-teal/10 text-teal"
  );
}

