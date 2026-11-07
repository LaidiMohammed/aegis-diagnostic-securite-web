import type { Severity } from "@/lib/demo-data";

const LABEL: Record<Severity, string> = {
  critical: "Critique",
  high: "Élevée",
  medium: "Moyenne",
  low: "Basse",
  info: "Info",
};

const STYLE: Record<Severity, string> = {
  critical: "text-danger border-danger",
  high: "text-danger border-danger/70",
  medium: "text-amber border-amber",
  low: "text-muted border-line-strong/40",
  info: "text-faint border-line",
};

export default function SeverityChip({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center border rounded-sm px-2 py-0.5 font-mono text-[10px] uppercase tracking-[0.12em] ${STYLE[severity]}`}
    >
      {LABEL[severity]}
    </span>
  );
}
