// Port of src/app/account/preferences/page.tsx + time-zone-form.tsx. The
// route is in the "bare" group: like the Next page it picks the portal
// shell for client roles and the app shell otherwise.
import { useQueryClient } from "@tanstack/react-query";
import { Clock3 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { action, ApiError, formObject } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { sessionQueryKey, useSession } from "@/lib/session";
import { PageHeader } from "./page-header";
import { AppShell, ClientPortalShell } from "./shells";
import { PageLoading, usePageData, type ActionState } from "./ui";

type PreferencesData = {
  timeZone: string;
  timeZones: string[];
  currentDisplay: string;
  isClient: boolean;
};

const queryKey = ["platform", "preferences"];

export default function PreferencesPage() {
  usePageTitle(null);
  const session = useSession().data;
  const { data } = usePageData<PreferencesData>(
    queryKey,
    "/api/app/platform/preferences",
  );
  if (!data || !session) return <PageLoading />;
  const content = (
    <>
      <PageHeader
        title="Personal preferences"
        description="Choose how dates and times appear throughout DingoDocs."
      />
      <div className="px-4 py-6 sm:px-6 lg:px-8">
        <section className="max-w-2xl rounded-xl border bg-paper p-5">
          <div className="flex items-start gap-3">
            <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-primary-soft text-[var(--harbour-700)]">
              <Clock3 className="size-4" aria-hidden="true" />
            </span>
            <div>
              <h2 className="font-semibold">Time zone</h2>
              <p className="mt-1 text-sm text-slate-500">
                Date-time values are stored as UTC instants and displayed in
                your selected IANA time zone.
              </p>
            </div>
          </div>
          <TimeZoneForm
            timeZone={data.timeZone}
            timeZones={data.timeZones}
            currentDisplay={data.currentDisplay}
          />
        </section>
      </div>
    </>
  );
  const shellProps = {
    organisationName: session.organisation?.name ?? "",
    userName: session.user.name || session.user.email,
  };
  return data.isClient ? (
    <ClientPortalShell {...shellProps}>{content}</ClientPortalShell>
  ) : (
    <AppShell {...shellProps}>{content}</AppShell>
  );
}

export function TimeZoneForm({
  timeZone,
  timeZones,
  currentDisplay,
}: {
  timeZone: string;
  timeZones: readonly string[];
  currentDisplay: string;
}) {
  const client = useQueryClient();
  const [state, setState] = useState<ActionState>({});
  const [pending, setPending] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    try {
      const result = await action<ActionState>(
        "/api/app/platform/update-time-zone",
        formObject(event.currentTarget),
      );
      setState(result.data ?? {});
      await Promise.all([
        client.invalidateQueries({ queryKey }),
        client.invalidateQueries({ queryKey: sessionQueryKey }),
      ]);
    } catch (error) {
      setState({
        error:
          error instanceof ApiError ? error.message : "Could not save time zone",
      });
    } finally {
      setPending(false);
    }
  }

  return (
    <form
      onSubmit={onSubmit}
      method="post"
      action="/account/preferences"
      className="mt-5 space-y-4"
    >
      <label className="block text-sm font-medium" htmlFor="timeZone">
        Display time zone
      </label>
      {/* Keyed so the post-action form reset uses the newly saved zone. */}
      <select
        key={timeZone}
        id="timeZone"
        name="timeZone"
        defaultValue={timeZone}
        className="min-h-11 w-full rounded-md border bg-paper px-3 text-sm"
      >
        {timeZones.map((zone) => (
          <option key={zone} value={zone}>
            {zone}
          </option>
        ))}
      </select>
      <p className="text-sm text-slate-500">
        Current local display: {currentDisplay}
      </p>
      <Button type="submit" disabled={pending}>
        {pending ? "Saving…" : "Save time zone"}
      </Button>
      {state.error || state.message ? (
        <p
          role={state.error ? "alert" : "status"}
          className={`text-sm ${state.error ? "text-red-700" : "text-slate-600"}`}
        >
          {state.error ?? state.message}
        </p>
      ) : null}
    </form>
  );
}
