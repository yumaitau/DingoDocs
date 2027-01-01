// Port of src/app/(app)/engagements/[id]/page.tsx and
// src/features/engagements/engagement-actions-menu.tsx.
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import {
  ArrowLeftRight,
  CalendarDays,
  ChevronDown,
  CircleCheck,
  Clock3,
  FileText,
  History,
  ShieldCheck,
  Target,
  Users,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type InputHTMLAttributes } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { StatusPill } from "@/components/ui/status-pill";
import { WorkspaceRefreshWarning } from "@/components/ui/workspace-refresh-warning";
import { usePageTitle } from "@/lib/head";
import { revealInScroller } from "@/lib/scroll";
import { cn, formatDate } from "@/lib/utils";
import { isTransientRefreshError } from "@/lib/workspace";
import { assessmentTypes } from "./engagements";
import type { Engagement } from "./types";
import {
  ActionForm,
  field,
  Loading,
  LoadError,
  PageHeader,
  usePageData,
} from "./ui";
import { EngagementWorkspaceSection } from "./workspace-sections";

const P = "/api/app/engagements";

export const tabs = [
  "Overview",
  "Scope",
  "Assets",
  "Rules of Engagement",
  "Team",
  "Methodology",
  "Findings",
  "Evidence",
  "Notes",
  "Timeline",
  "Cleanup",
  "Tasks",
  "Time Tracking",
  "Reports",
  "QA",
  "Retesting",
  "Client Portal",
  "Audit History",
];

export function slug(value: string) {
  return value.toLowerCase().replaceAll(" ", "-");
}

type EngagementPageData = {
  engagement: Engagement;
  clientName: string | null;
  counts: {
    findings: number;
    evidence: number;
    tasks: number;
    members: number;
  };
  organisationId: string;
  userId: string;
  timeZone: string;
  nextStatuses: string[];
  canViewAudit?: boolean;
  canEditDetails?: boolean;
};

export function EngagementPage() {
  const { id = "" } = useParams();
  const [params] = useSearchParams();
  const view = params.get("view");
  const data = usePageData<EngagementPageData>(
    `${P}/engagements/${encodeURIComponent(id)}`,
  );
  usePageTitle(null);
  if (data.isPending) return <Loading />;
  if (
    data.isError &&
    (data.data === undefined ||
      (view !== "findings" &&
        (view !== "evidence" || !isTransientRefreshError(data.error))))
  ) {
    return <LoadError error={data.error} />;
  }
  const {
    engagement,
    clientName,
    counts,
    organisationId,
    userId,
    timeZone,
    nextStatuses,
    canViewAudit = true,
    canEditDetails = false,
  } = data.data;
  const active = tabs.find((tab) => slug(tab) === view) ?? "Overview";
  return (
    <>
      <PageHeader
        title={engagement.name}
        description={`${clientName ?? "Client"} · ${engagement.reference} · ${engagement.type}`}
        breadcrumbs={[
          { label: "Engagements", href: "/engagements" },
          { label: engagement.name },
        ]}
        actions={
          <>
            <StatusPill
              tone={engagement.health === "at_risk" ? "warning" : "success"}
            >
              {engagement.health.replaceAll("_", " ")}
            </StatusPill>
            <EngagementActionsMenu
              engagementId={id}
              canViewAudit={canViewAudit}
            />
          </>
        }
      />
      <SectionTabs engagementId={id} active={active} />
      <div className="px-4 py-6 sm:px-6">
        {data.isError ? (
          <WorkspaceRefreshWarning
            section="engagement"
            error={data.error}
            preserveDrafts={view === "findings"}
            fetching={data.isFetching}
            retry={() => void data.refetch()}
          />
        ) : null}
        {active === "Overview" ? (
          <>
            <Overview
              engagement={engagement}
              client={clientName ?? "Unknown client"}
              counts={counts}
            />
            {canEditDetails ? (
              <EngagementDetails engagement={engagement} />
            ) : null}
            <EngagementStatusPanel engagementId={id} options={nextStatuses} />
          </>
        ) : (
          <EngagementWorkspaceSection
            title={active}
            engagementId={id}
            organisationId={organisationId}
            userId={userId}
            timeZone={timeZone}
          />
        )}
      </div>
    </>
  );
}

function SectionTabs({
  engagementId,
  active,
}: {
  engagementId: string;
  active: string;
}) {
  const navRef = useRef<HTMLElement>(null);
  // The row is wider than most screens: bring the current section into view.
  useEffect(() => {
    const nav = navRef.current;
    const current = nav?.querySelector<HTMLElement>('[aria-current="page"]');
    if (nav && current) revealInScroller(nav, current);
  }, [active]);
  return (
    <nav
      ref={navRef}
      aria-label="Engagement sections"
      className="scrollbar-subtle mt-3 overflow-x-auto border-b bg-paper px-4 sm:px-6"
    >
      <div className="flex min-w-max gap-1">
        {tabs.map((tab) => (
          <Link
            key={tab}
            to={`/engagements/${encodeURIComponent(engagementId)}?view=${slug(tab)}`}
            aria-current={active === tab ? "page" : undefined}
            className={cn(
              "border-b-2 px-3 py-3 text-xs font-medium focus-visible:outline-offset-[-3px]",
              active === tab
                ? "border-[var(--harbour-600)] text-[var(--harbour-700)]"
                : "border-transparent text-slate-500 hover:text-slate-800",
            )}
          >
            {tab}
          </Link>
        ))}
      </div>
    </nav>
  );
}

function Overview({
  engagement,
  client,
  counts,
}: {
  engagement: Engagement;
  client: string;
  counts: EngagementPageData["counts"];
}) {
  const summary: Array<[string, number, LucideIcon]> = [
    ["Findings", counts.findings, ShieldCheck],
    ["Evidence files", counts.evidence, FileText],
    ["Open tasks", counts.tasks, CircleCheck],
    ["Team members", counts.members, Users],
  ];
  return (
    <div className="space-y-6">
      <section className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        {summary.map(([label, value, Icon]) => (
          <div key={label} className="relative rounded-xl border p-4">
            <Icon className="absolute right-4 top-4 size-4 text-slate-500" />
            <p className="metric-value pr-5">{value}</p>
            <p className="mt-1.5 text-sm font-medium">{label}</p>
          </div>
        ))}
      </section>
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1.35fr)_minmax(320px,0.65fr)]">
        <section className="rounded-xl border bg-paper">
          <div className="border-b p-5">
            <h2 className="text-base font-semibold">Engagement brief</h2>
          </div>
          <dl className="grid gap-x-8 gap-y-5 p-5 sm:grid-cols-2">
            <BriefItem label="Client" value={client} asWritten />
            <BriefItem label="Assessment type" value={engagement.type} />
            <BriefItem
              label="Status"
              value={engagement.status.replaceAll("_", " ")}
            />
            <BriefItem
              label="Classification"
              value={engagement.securityClassification}
            />
            <BriefItem
              label="Start date"
              value={formatDate(engagement.startDate)}
              icon={CalendarDays}
            />
            <BriefItem
              label="Reporting deadline"
              value={formatDate(engagement.reportingDeadline)}
              icon={Clock3}
            />
          </dl>
          {engagement.objectives ? (
            <div className="border-t p-5">
              <h3 className="text-xs font-medium text-slate-500">Objectives</h3>
              <p className="mt-2 max-w-[75ch] whitespace-pre-wrap text-sm leading-6 text-slate-700">
                {engagement.objectives}
              </p>
            </div>
          ) : null}
        </section>
        <section className="rounded-xl border bg-paper p-5">
          <h2 className="text-base font-semibold">Delivery progress</h2>
          <div className="mt-5 flex items-end justify-between">
            <span className="text-3xl font-semibold tracking-[-0.03em]">
              {engagement.progress}%
            </span>
            <StatusPill tone="info">
              {engagement.status.replaceAll("_", " ")}
            </StatusPill>
          </div>
          <div className="mt-3 h-2 rounded-full bg-muted">
            <div
              className="h-full rounded-full bg-[var(--harbour-500)]"
              style={{
                width: `${Math.max(0, Math.min(100, Number(engagement.progress) || 0))}%`,
              }}
            />
          </div>
          <p className="mt-4 text-xs leading-5 text-slate-500">
            Progress averages finished tasks, applied runbook steps, and
            findings at or past publication.
          </p>
        </section>
      </div>
    </div>
  );
}

function BriefItem({
  label,
  value,
  icon: Icon,
  asWritten = false,
}: {
  label: string;
  value: string;
  icon?: LucideIcon;
  /** Names keep the spelling they were given. */
  asWritten?: boolean;
}) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd
        className={`mt-1 flex items-center gap-1.5 text-sm ${asWritten ? "" : "capitalize"}`}
      >
        {Icon ? <Icon className="size-3.5 text-slate-400" /> : null}
        {value}
      </dd>
    </div>
  );
}

const longFields = [
  ["objectives", "Objectives"],
  ["assumptions", "Assumptions"],
  ["constraints", "Constraints"],
  ["dependencies", "Dependencies"],
] as const;

function EngagementDetails({ engagement }: { engagement: Engagement }) {
  const [open, setOpen] = useState(false);
  return (
    <section className="mt-6 rounded-xl border bg-paper p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-semibold">Engagement details</h2>
          <p className="mt-1 text-sm text-slate-500">
            The standard report prints the constraints. A template can include
            the objectives with {"{{engagement.objectives}}"}.
          </p>
        </div>
        <Button
          type="button"
          variant="secondary"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          {open ? "Close" : "Edit details"}
        </Button>
      </div>
      {open ? (
        <EngagementDetailsForm
          current={engagement}
          onDone={() => setOpen(false)}
        />
      ) : null}
    </section>
  );
}

function EngagementDetailsForm({
  current,
  onDone,
}: {
  current: Engagement;
  onDone: () => void;
}) {
  // The version that was opened, so a background refresh neither discards the
  // edit nor lets it overwrite a colleague's change unnoticed.
  const [engagement] = useState(current);
  const types = assessmentTypes.includes(engagement.type)
    ? assessmentTypes
    : [engagement.type, ...assessmentTypes];
  const input = (
    name: string,
    label: string,
    value: string | null,
    props: InputHTMLAttributes<HTMLInputElement> = {},
  ) => (
    <label className="text-xs font-medium text-slate-600">
      {label}
      <input
        className={`${field} mt-1`}
        name={name}
        defaultValue={value ?? ""}
        {...props}
      />
    </label>
  );
  return (
    <ActionForm
      path={`${P}/engagements/${encodeURIComponent(engagement.id)}/update-details`}
      reset={false}
      onDone={onDone}
      className="mt-4 grid gap-3 sm:grid-cols-2"
    >
      <input type="hidden" name="version" value={engagement.version ?? ""} />
      {input("name", "Engagement name", engagement.name, {
        required: true,
        minLength: 3,
        maxLength: 160,
      })}
      {input("reference", "Reference", engagement.reference, {
        required: true,
        minLength: 2,
        maxLength: 80,
      })}
      <label className="text-xs font-medium text-slate-600">
        Assessment type
        <select
          className={`${field} mt-1`}
          name="type"
          defaultValue={engagement.type}
        >
          {types.map((type) => (
            <option key={type}>{type}</option>
          ))}
        </select>
      </label>
      {input(
        "securityClassification",
        "Classification",
        engagement.securityClassification,
        { required: true, minLength: 2, maxLength: 80 },
      )}
      {input("startDate", "Start date", engagement.startDate, {
        type: "date",
        required: Boolean(engagement.startDate),
      })}
      {input("endDate", "End date", engagement.endDate, {
        type: "date",
        required: Boolean(engagement.endDate),
      })}
      {input(
        "reportingDeadline",
        "Reporting deadline",
        engagement.reportingDeadline,
        { type: "date" },
      )}
      {longFields.map(([name, label]) => (
        <label
          key={name}
          className="text-xs font-medium text-slate-600 sm:col-span-2"
        >
          {label}
          <textarea
            className="mt-1 w-full rounded-md border bg-paper p-3 text-sm"
            name={name}
            rows={3}
            maxLength={10000}
            defaultValue={engagement[name] ?? ""}
          />
        </label>
      ))}
      <Button type="submit" className="sm:w-fit">
        Save details
      </Button>
    </ActionForm>
  );
}

/** Port of EngagementStatusPanel (workspace-sections.tsx). */
function EngagementStatusPanel({
  engagementId,
  options,
}: {
  engagementId: string;
  options: string[];
}) {
  if (!options.length) return null;
  return (
    <section className="mt-6 rounded-xl border bg-paper p-5">
      <div className="flex items-start gap-3">
        <ShieldCheck className="mt-0.5 size-5 text-[var(--harbour-600)]" />
        <div>
          <h2 className="font-semibold">Delivery status</h2>
          <p className="mt-1 text-sm text-slate-500">
            Transitions are validated server-side and written to audit history.
          </p>
        </div>
      </div>
      <ActionForm
        path={`${P}/engagements/${encodeURIComponent(engagementId)}/transition-engagement`}
        className="mt-4 grid gap-3 sm:grid-cols-[minmax(180px,0.5fr)_1fr_auto]"
      >
        <label className="text-xs font-medium text-slate-600">
          Next status
          <select className={`${field} mt-1`} name="toStatus">
            {options.map((option) => (
              <option key={option} value={option}>
                {option.replaceAll("_", " ")}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs font-medium text-slate-600">
          Reason
          <input className={`${field} mt-1`} name="reason" maxLength={500} />
        </label>
        <Button type="submit" className="self-end">
          Change status
        </Button>
      </ActionForm>
    </section>
  );
}

export function EngagementActionsMenu({
  engagementId,
  canViewAudit = true,
}: {
  engagementId: string;
  canViewAudit?: boolean;
}) {
  const itemClass =
    "flex cursor-default items-center gap-2 rounded-md px-2.5 py-2 text-sm text-slate-700 outline-none focus:bg-[var(--harbour-50)] focus:text-[var(--harbour-700)]";
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <Button type="button" variant="secondary">
          More actions
          <ChevronDown className="size-4" aria-hidden="true" />
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={6}
          className="z-50 min-w-52 rounded-lg border bg-paper p-1.5 shadow-[0_16px_40px_rgba(28,45,65,0.16)]"
        >
          <DropdownMenu.Item asChild className={itemClass}>
            <Link
              to={`/engagements/${encodeURIComponent(engagementId)}?view=scope`}
            >
              <Target className="size-4 text-slate-500" aria-hidden="true" />
              Manage scope
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Item asChild className={itemClass}>
            <Link
              to={`/engagements/${encodeURIComponent(engagementId)}?view=findings`}
            >
              <ShieldCheck
                className="size-4 text-slate-500"
                aria-hidden="true"
              />
              Draft finding
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Item asChild className={itemClass}>
            <Link
              to={`/engagements/${encodeURIComponent(engagementId)}?view=reports`}
            >
              <FileText className="size-4 text-slate-500" aria-hidden="true" />
              Manage reports
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Separator className="my-1 border-t" />
          <DropdownMenu.Item asChild className={itemClass}>
            <Link to="/imports">
              <ArrowLeftRight
                className="size-4 text-slate-500"
                aria-hidden="true"
              />
              Import scanner output
            </Link>
          </DropdownMenu.Item>
          {canViewAudit ? (
            <DropdownMenu.Item asChild className={itemClass}>
              <Link to={`/audit?q=${encodeURIComponent(engagementId)}`}>
                <History className="size-4 text-slate-500" aria-hidden="true" />
                View audit trail
              </Link>
            </DropdownMenu.Item>
          ) : null}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
