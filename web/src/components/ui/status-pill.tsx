import { cn } from "@/lib/utils";

const tones = {
  neutral: "bg-slate-100 text-slate-700",
  info: "bg-slate-100 text-slate-700",
  success: "bg-emerald-50 text-emerald-800",
  warning: "bg-amber-50 text-amber-900",
  danger: "bg-red-50 text-red-800",
};

export function StatusPill({
  children,
  tone = "neutral",
  className,
}: {
  children: React.ReactNode;
  tone?: keyof typeof tones;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "status-pill inline-flex w-fit max-w-full items-center gap-1.5 rounded-md px-2 py-1 text-xs font-medium",
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

function severityColour(value: string) {
  switch (value) {
    case "critical":
      return "bg-red-100 text-red-900";
    case "high":
      return "bg-orange-200 text-orange-950 font-semibold";
    case "medium":
      return "bg-amber-50 text-amber-900";
    case "low":
      return "bg-sky-100 text-sky-900";
    default:
      return tones.neutral;
  }
}

export function SeverityPill({
  value,
  count,
}: {
  value: string;
  count?: number;
}) {
  return (
    <StatusPill
      className={cn(
        "capitalize",
        count === 0 ? tones.neutral : severityColour(value),
      )}
    >
      {value}
      {count !== undefined && `: ${count}`}
    </StatusPill>
  );
}
