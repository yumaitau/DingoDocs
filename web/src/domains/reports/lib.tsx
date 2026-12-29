// OWNED BY reports. Shared types/helpers for the reports pages.
import { ChevronRight } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";

export type ReportCondition = {
  field: string;
  operator: "equals" | "not_equals" | "truthy";
  value?: string | boolean;
};

export type ReportSectionDefinition = {
  id: string;
  type: string;
  title?: string;
  content?: string;
  reusableKey?: string;
  condition?: ReportCondition;
  options?: Record<string, string | number | boolean>;
};

export type ReportExam = {
  type: "osai";
  osid: string;
  candidateName: string;
  candidateEmail: string;
};

export type ReportTemplateDefinition = {
  exam?: ReportExam;
  sections: ReportSectionDefinition[];
  reusableContent?: Record<string, string>;
  variables?: Record<string, string>;
  branding: {
    organisationName?: string;
    logoUrl?: string;
    clientLogoUrl?: string;
    primaryColour: string;
    accentColour: string;
    whiteLabel?: boolean;
    tagline?: string;
    [key: string]: unknown;
  };
  typography: {
    bodyFont: string;
    headingFont: string;
    bodySize: number;
    pageSize?: "A4" | "LETTER";
  };
  header: { left?: string; right?: string; showRule?: boolean };
  footer: { left?: string; showPageNumbers?: boolean };
  watermark?: string;
  classification: string;
  approvals?: Array<{ role: string; required: boolean }>;
  signatures?: Array<{ label: string; role: string }>;
};

/** Port of src/lib/reports/layout.ts (client-side parts). */
export const sectionTypes = [
  "cover",
  "executive_summary",
  "reusable_content",
  "prose",
  "code",
  "image",
  "findings",
  "scope",
  "assets",
  "chart",
  "risk_matrix",
  "evidence",
  "appendix",
  "page_break",
  "table_of_contents",
  "confidentiality",
  "document_control",
  "methodology",
  "severity_ratings",
  "recommendations",
  "compliance",
  "glossary",
  "contacts",
] as const;

export const MAX_IMAGE_LENGTH = 8_000_000;

export function safeReportImage(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > MAX_IMAGE_LENGTH)
    return undefined;
  return /^data:image\/(?:png;base64,iVBORw0KGgo|jpeg;base64,\/9j\/)[A-Za-z0-9+/]+=*$/.test(
    value,
  )
    ? value
    : undefined;
}

export function osaiFileStem(osid: string) {
  const normalized = osid.trim().toUpperCase();
  if (!/^OS-\d{3,12}$/.test(normalized))
    throw new Error("Enter your OSID as OS- followed by your candidate number");
  return `OSAI-${normalized}-Exam-Report`;
}

export function osaiReadiness(
  sections: ReportSectionDefinition[],
  osid: string,
) {
  const issues: string[] = [];
  try {
    osaiFileStem(osid);
  } catch {
    issues.push("Enter a valid OSID before downloading the exam PDF.");
  }
  const placeholders = sections.filter((s) =>
    /\[Write |\[Paste |\[Enter |HOSTNAME|X\.X\.X\.X/.test(
      `${s.title ?? ""}\n${s.content ?? ""}`,
    ),
  );
  if (placeholders.length)
    issues.push(
      `${placeholders.length} blocks still contain starter instructions. Complete or remove unused blocks.`,
    );
  const missingImages = sections.filter(
    (s) => s.type === "image" && !safeReportImage(s.options?.imageDataUri),
  );
  if (missingImages.length)
    issues.push(
      `${missingImages.length} screenshot blocks need evidence images.`,
    );
  if (!sections.some((s) => s.type === "code" && s.content?.trim()))
    issues.push(
      "Add commands, queries, prompts, scripts and console output as selectable text.",
    );
  return issues;
}

/** Port of src/lib/time-zone.ts#formatDateTime. */
export function formatDateTime(
  value: Date | string | null | undefined,
  timeZone: string,
) {
  if (!value) return "Not set";
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return "Not set";
  try {
    return new Intl.DateTimeFormat("en-AU", {
      day: "numeric",
      month: "short",
      year: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZone,
      timeZoneName: "short",
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export function safeExternalHttpUrl(value: string | null | undefined) {
  if (!value) return null;
  const trimmed = value.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      !parsed.hostname
    ) {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

/** crypto.randomUUID() with a fallback for non-secure (plain http) origins. */
export function newBlockId(): string {
  const webCrypto: Crypto | undefined = globalThis.crypto;
  if (typeof webCrypto?.randomUUID === "function")
    return webCrypto.randomUUID();
  const bytes = new Uint8Array(16);
  if (typeof webCrypto?.getRandomValues === "function") {
    webCrypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1)
      bytes[i] = Math.floor(Math.random() * 256);
  }
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0"));
  return `${hex.slice(0, 4).join("")}-${hex.slice(4, 6).join("")}-${hex.slice(6, 8).join("")}-${hex.slice(8, 10).join("")}-${hex.slice(10).join("")}`;
}

export const field =
  "mt-1 min-h-11 w-full rounded-md border bg-paper px-3 text-sm outline-none focus:border-[var(--harbour-500)]";

/**
 * Local copy of src/components/page-header.tsx (platform owns the shared
 * port; the integrator dedupes). Same markup, text and landmarks.
 */
export function PageHeader({
  title,
  description,
  actions,
  breadcrumbs,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  breadcrumbs?: Array<{ label: string; href?: string }>;
}) {
  return (
    <header className="border-b bg-paper px-4 py-5 sm:px-6 lg:px-8">
      {breadcrumbs?.length ? (
        <nav
          aria-label="Breadcrumb"
          className="mb-3 flex flex-wrap items-center gap-1 text-xs text-slate-500"
        >
          {breadcrumbs.map((crumb, index) => (
            <span
              className="flex min-w-0 items-center gap-1"
              key={`${crumb.label}-${index}`}
            >
              {index ? (
                <ChevronRight aria-hidden="true" className="size-3" />
              ) : null}
              {crumb.href ? (
                <Link
                  to={crumb.href}
                  className="-my-1 py-1 hover:text-slate-800"
                >
                  {crumb.label}
                </Link>
              ) : (
                <span aria-current="page">{crumb.label}</span>
              )}
            </span>
          ))}
        </nav>
      ) : null}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-[-0.02em] sm:text-2xl">
            {title}
          </h1>
          {description ? (
            <p className="mt-1 max-w-[70ch] wrap-anywhere text-sm leading-6 text-slate-600">
              {description}
            </p>
          ) : null}
        </div>
        {actions ? (
          <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
            {actions}
          </div>
        ) : null}
      </div>
    </header>
  );
}

export function PageLoading() {
  return (
    <div className="px-4 py-6 text-sm text-slate-500 sm:px-6 lg:px-8">
      Loading…
    </div>
  );
}

/** Throws a 404 Response so the route errorElement renders NotFound. */
export function throwIfNotFound(error: unknown) {
  if (
    error &&
    typeof error === "object" &&
    "status" in error &&
    (error as { status: number }).status === 404
  )
    throw new Response("", { status: 404 });
  if (error) throw error;
}
