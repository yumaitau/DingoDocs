// Port of src/app/(app)/integrations/page.tsx.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef } from "react";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { StatusPill } from "@/components/ui/status-pill";
import { action, api, ApiError, redirectOnAuthError } from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { countLabel, formatDate } from "@/lib/utils";
import {
  AiConfigurationForm,
  AiDraftForm,
  ApiKeyForm,
  integrationsQueryKey,
  NotificationChannelForm,
  RotateWebhookForm,
  WebhookForm,
} from "./forms";
import { PageHeader } from "./page-header";

export type IntegrationsPageData = {
  keys: Array<{
    id: string;
    name: string;
    kind: string;
    prefix: string;
    scopes: string[];
    expiresAt: string | null;
    serviceAccount: string | null;
  }>;
  hooks: Array<{
    id: string;
    name: string;
    url: string;
    events: string[];
    enabled?: boolean;
    version: number;
  }>;
  channels: Array<{
    id: string;
    name: string;
    provider: string;
    enabled?: boolean;
  }>;
  ai: {
    provider: string;
    model: string;
    baseUrl?: string | null;
    hasApiKey?: boolean;
    enabled: boolean;
  } | null;
  failures: Array<{
    id: string;
    webhookId?: string;
    eventType?: string;
    status?: string;
    attempts?: number;
    responseStatus?: string | null;
    lastError?: string | null;
    createdAt?: string;
  }>;
  scopes: string[];
  notificationProviders: string[];
  aiProviders: string[];
  aiConfirmation: string;
  defaultApiKeyLifetimeDays: number;
  maxApiKeyLifetimeDays: number;
};

export function useIntegrationsPage() {
  return useQuery({
    queryKey: integrationsQueryKey,
    queryFn: () =>
      api<IntegrationsPageData>("/api/app/integrationsops/integrations"),
  });
}

function RevokeKey({
  apiKey,
}: {
  apiKey: IntegrationsPageData["keys"][number];
}) {
  const queryClient = useQueryClient();
  const inFlight = useRef(false);
  const revoke = useMutation({
    mutationFn: () =>
      action("/api/app/integrationsops/revoke-api-key", {
        apiKeyId: apiKey.id,
      }),
    onError: (error) => {
      redirectOnAuthError(error);
    },
    onSettled: () => {
      inFlight.current = false;
      return queryClient.invalidateQueries({ queryKey: integrationsQueryKey });
    },
  });
  return (
    <div className="flex flex-col items-end gap-1">
      <ConfirmButton
        title="Revoke API key?"
        description={`Anything using ${apiKey.name} (${apiKey.prefix}…) will lose access immediately. This cannot be undone.`}
        confirmLabel="Revoke key"
        disabled={revoke.isPending}
        onConfirm={() => {
          if (inFlight.current || revoke.isPending) return;
          inFlight.current = true;
          revoke.mutate();
        }}
      >
        Revoke
      </ConfirmButton>
      {revoke.isError ? (
        <p role="alert" className="text-xs text-red-700">
          {revoke.error instanceof ApiError
            ? revoke.error.message
            : "Could not revoke API key"}
        </p>
      ) : null}
    </div>
  );
}

function WebhookControls({
  hook,
}: {
  hook: IntegrationsPageData["hooks"][number];
}) {
  const queryClient = useQueryClient();
  const inFlight = useRef(false);
  const enabled = hook.enabled !== false;
  const toggle = useMutation({
    mutationFn: (nextEnabled: boolean) =>
      action("/api/app/integrationsops/toggle-webhook", {
        webhookId: hook.id,
        enabled: nextEnabled,
      }),
    onError: (error) => {
      redirectOnAuthError(error);
    },
    onSettled: () => {
      inFlight.current = false;
      return queryClient.invalidateQueries({ queryKey: integrationsQueryKey });
    },
  });
  const remove = useMutation({
    mutationFn: () =>
      action("/api/app/integrationsops/delete-webhook", {
        webhookId: hook.id,
      }),
    onError: (error) => {
      redirectOnAuthError(error);
    },
    onSettled: () => {
      inFlight.current = false;
      return queryClient.invalidateQueries({ queryKey: integrationsQueryKey });
    },
  });
  const busy = toggle.isPending || remove.isPending;
  const error = remove.isError
    ? remove.error instanceof ApiError
      ? remove.error.message
      : "Could not remove webhook"
    : toggle.isError
      ? toggle.error instanceof ApiError
        ? toggle.error.message
        : "Could not update webhook"
      : null;
  return (
    <div className="flex flex-col items-end gap-1">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          size="sm"
          variant="secondary"
          disabled={busy}
          onClick={() => {
            if (inFlight.current || busy) return;
            inFlight.current = true;
            toggle.mutate(!enabled);
          }}
        >
          {enabled ? "Pause" : "Resume"}
        </Button>
        <ConfirmButton
          title="Remove webhook?"
          description={`Removing ${hook.name} stops outbound deliveries and clears its pending delivery history immediately. This cannot be undone.`}
          confirmLabel="Remove webhook"
          disabled={busy}
          onConfirm={() => {
            if (inFlight.current || busy) return;
            inFlight.current = true;
            remove.mutate();
          }}
        >
          Remove
        </ConfirmButton>
      </div>
      {error ? (
        <p role="alert" className="text-xs text-red-700">
          {error}
        </p>
      ) : null}
    </div>
  );
}

function ChannelControls({
  channel,
}: {
  channel: IntegrationsPageData["channels"][number];
}) {
  const queryClient = useQueryClient();
  const inFlight = useRef(false);
  const enabled = channel.enabled !== false;
  const toggle = useMutation({
    mutationFn: (nextEnabled: boolean) =>
      action("/api/app/integrationsops/toggle-notification-channel", {
        channelId: channel.id,
        enabled: nextEnabled,
      }),
    onError: (error) => {
      redirectOnAuthError(error);
    },
    onSettled: () => {
      inFlight.current = false;
      return queryClient.invalidateQueries({ queryKey: integrationsQueryKey });
    },
  });
  const remove = useMutation({
    mutationFn: () =>
      action("/api/app/integrationsops/delete-notification-channel", {
        channelId: channel.id,
      }),
    onError: (error) => {
      redirectOnAuthError(error);
    },
    onSettled: () => {
      inFlight.current = false;
      return queryClient.invalidateQueries({ queryKey: integrationsQueryKey });
    },
  });
  const busy = toggle.isPending || remove.isPending;
  const error = remove.isError
    ? remove.error instanceof ApiError
      ? remove.error.message
      : "Could not remove notification channel"
    : toggle.isError
      ? toggle.error instanceof ApiError
        ? toggle.error.message
        : "Could not update notification channel"
      : null;
  return (
    <div className="flex flex-col items-end gap-1">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          size="sm"
          variant="secondary"
          disabled={busy}
          onClick={() => {
            if (inFlight.current || busy) return;
            inFlight.current = true;
            toggle.mutate(!enabled);
          }}
        >
          {enabled ? "Pause" : "Resume"}
        </Button>
        <ConfirmButton
          title="Remove notification channel?"
          description={`Removing ${channel.name} (${channel.provider}) stops future notifications to this destination immediately. This cannot be undone.`}
          confirmLabel="Remove channel"
          disabled={busy}
          onConfirm={() => {
            if (inFlight.current || busy) return;
            inFlight.current = true;
            remove.mutate();
          }}
        >
          Remove
        </ConfirmButton>
      </div>
      {error ? (
        <p role="alert" className="text-xs text-red-700">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export function IntegrationsView({ data }: { data: IntegrationsPageData }) {
  const { keys, hooks, channels, ai, failures } = data;
  const hookNames = new Map(hooks.map((hook) => [hook.id, hook.name]));
  const detailedFailures = failures.filter(
    (failure) =>
      failure.eventType ||
      failure.lastError ||
      failure.status ||
      failure.responseStatus,
  );
  return (
    <>
      <PageHeader
        title="Integrations and automation"
        description="Capture pen-test write-ups and evidence from the CLI with scoped MCP tools, alongside webhooks and automation."
      />
      <div className="grid grid-cols-1 gap-6 px-4 py-6 sm:px-6 xl:grid-cols-2">
        <section className="min-w-0 xl:col-span-2">
          <p className="text-xs font-semibold uppercase tracking-wide text-primary-hover">
            Built for the terminal
          </p>
          <h2 className="mt-1 text-xl font-semibold text-slate-950">
            MCP server for live testing notes
          </h2>
          <p className="mt-2 max-w-3xl text-sm text-slate-700">
            Give your CLI agent or scanner a scoped credential and stream
            evidence, testing-journal notes, timeline events, draft findings,
            and Nuclei/Nmap/Nessus/ZAP/Burp imports as the engagement happens.
            Changes follow the same tenant boundaries as the web app and are
            recorded with the API key and service account alongside the person
            who created the key. Imported findings stay draft until a consultant
            publishes them.
          </p>
          <pre className="mt-4 overflow-x-auto rounded-lg bg-slate-950 p-4 text-xs text-slate-100">
            <code>{`# stdio MCP (CLI agents)
DINGODOCS_URL=http://localhost:3000
DINGODOCS_API_KEY=dd_pat_… pnpm mcp

# HTTP MCP (scanners and unattended tools)
POST /api/mcp
Authorization: Bearer dd_svc_…`}</code>
          </pre>
          <p className="mt-3 text-xs text-slate-700">
            Tools include <code>ingest_scanner_results</code>,{" "}
            <code>add_testing_note</code>, <code>add_timeline_entry</code>,{" "}
            <code>capture_evidence</code>, <code>create_finding_write_up</code>,
            and <code>attach_evidence_to_finding</code>. Recommended scopes:{" "}
            <code>engagements:read</code>, <code>engagements:write</code>,{" "}
            <code>findings:read</code>, <code>findings:write</code>,{" "}
            <code>evidence:write</code>, <code>notes:write</code>,{" "}
            <code>imports:write</code>, <code>tasks:read</code>,{" "}
            <code>tasks:write</code>.
          </p>
        </section>
        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">API credentials</h2>
          <p className="mt-1 text-sm text-slate-500">
            Personal and service credentials are hashed at rest. Plaintext
            appears once.
          </p>
          <div className="mt-4">
            <ApiKeyForm
              scopes={data.scopes}
              defaultDays={data.defaultApiKeyLifetimeDays}
              maxDays={data.maxApiKeyLifetimeDays}
            />
          </div>
          {keys.length ? (
            <ul className="mt-5 divide-y border-t">
              {keys.map((key) => {
                const parsedExpiry = key.expiresAt
                  ? Date.parse(key.expiresAt)
                  : Number.NaN;
                const expired =
                  Number.isFinite(parsedExpiry) && parsedExpiry <= Date.now();
                return (
                  <li
                    key={key.id}
                    className="flex items-start gap-3 py-3 text-sm"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="font-medium">
                          {key.name} · {key.prefix}…
                        </p>
                        {expired ? (
                          <StatusPill tone="danger">expired</StatusPill>
                        ) : null}
                      </div>
                      <p className="mt-1 text-xs text-slate-500">
                        {key.kind}
                        {key.serviceAccount
                          ? ` · ${key.serviceAccount}`
                          : ""} · {key.scopes.join(", ")}
                      </p>
                      <p
                        className={
                          expired
                            ? "mt-1 text-xs font-medium text-red-700"
                            : "mt-1 text-xs text-slate-500"
                        }
                      >
                        {key.expiresAt
                          ? `${expired ? "Expired" : "Expires"} ${formatDate(key.expiresAt)}`
                          : "No expiry"}
                      </p>
                    </div>
                    <RevokeKey apiKey={key} />
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="mt-5 border-t pt-3 text-sm text-slate-500">
              No API credentials yet.
            </p>
          )}
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Signed webhooks</h2>
          <p className="mt-1 text-sm text-slate-500">
            HMAC-SHA256 signatures include an event ID and five-minute timestamp
            window.
          </p>
          <div className="mt-4">
            <WebhookForm />
          </div>
          {hooks.length ? (
            <ul className="mt-5 divide-y border-t">
              {hooks.map((hook) => (
                <li key={hook.id} className="py-3 text-sm">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="font-medium">
                          {hook.name} · secret v{hook.version}
                        </p>
                        {hook.enabled === false ? (
                          <StatusPill tone="warning">paused</StatusPill>
                        ) : null}
                      </div>
                      <p className="wrap-anywhere text-xs text-slate-500">
                        {hook.url}
                      </p>
                      <p className="mt-1 text-xs text-slate-500">
                        Events:{" "}
                        {hook.events.length ? hook.events.join(", ") : "all"}
                      </p>
                    </div>
                    <WebhookControls hook={hook} />
                  </div>
                  <div className="mt-2">
                    <RotateWebhookForm webhookId={hook.id} />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-5 border-t pt-3 text-sm text-slate-500">
              No webhooks yet.
            </p>
          )}
          {failures.length ? (
            <div className="mt-3 rounded bg-red-50 p-3 text-sm text-red-800">
              <p>
                {countLabel(
                  failures.length,
                  "webhook delivery failure requires",
                  "webhook delivery failures require",
                )}{" "}
                attention.
              </p>
              {detailedFailures.length ? (
                <details className="mt-2 text-xs">
                  <summary className="cursor-pointer font-medium">
                    View delivery failures
                  </summary>
                  <ul className="mt-2 space-y-2 border-t border-red-200 pt-2">
                    {detailedFailures.slice(0, 10).map((failure) => {
                      const hookName = failure.webhookId
                        ? hookNames.get(failure.webhookId)
                        : undefined;
                      const summaryParts = [
                        hookName,
                        failure.eventType,
                        failure.status,
                        typeof failure.attempts === "number"
                          ? countLabel(failure.attempts, "attempt")
                          : null,
                        failure.responseStatus
                          ? `HTTP ${failure.responseStatus}`
                          : null,
                      ].filter(Boolean);
                      return (
                        <li
                          key={failure.id}
                          className="rounded border border-red-200 bg-paper p-2 text-slate-700"
                        >
                          <p className="font-medium text-red-900">
                            {summaryParts.join(" · ")}
                          </p>
                          {failure.lastError ? (
                            <p className="mt-1 wrap-anywhere text-xs text-slate-600">
                              {failure.lastError}
                            </p>
                          ) : null}
                        </li>
                      );
                    })}
                  </ul>
                </details>
              ) : null}
            </div>
          ) : null}
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Notification channels</h2>
          <p className="mt-1 text-sm text-slate-500">
            In-app, SMTP, Teams, Slack, Discord, and generic webhook providers
            send titles and links only.
          </p>
          <div className="mt-4">
            <NotificationChannelForm providers={data.notificationProviders} />
          </div>
          {channels.length ? (
            <ul className="mt-5 divide-y border-t">
              {channels.map((channel) => (
                <li
                  key={channel.id}
                  className="flex flex-wrap items-start justify-between gap-3 py-3 text-sm"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">
                        {channel.name} · {channel.provider}
                      </span>
                      {channel.enabled === false ? (
                        <StatusPill tone="warning">paused</StatusPill>
                      ) : null}
                    </div>
                  </div>
                  <ChannelControls channel={channel} />
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-5 border-t pt-3 text-sm text-slate-500">
              No notification channels yet.
            </p>
          )}
        </section>

        <section className="rounded-xl border bg-paper p-5">
          <h2 className="font-semibold">Optional AI provider</h2>
          <p className="mt-1 text-sm text-slate-500">
            Deployment default: disabled. Organisation:{" "}
            {ai?.enabled ? `${ai.provider} / ${ai.model}` : "disabled"}.
          </p>
          <div className="mt-4">
            <AiConfigurationForm providers={data.aiProviders} current={ai} />
          </div>
          <div className="mt-6 border-t pt-5">
            <AiDraftForm confirmation={data.aiConfirmation} />
          </div>
        </section>
      </div>
    </>
  );
}

export default function IntegrationsPage() {
  usePageTitle(null);
  const query = useIntegrationsPage();
  if (query.error) throw query.error;
  if (!query.data)
    return (
      <div
        role="status"
        aria-live="polite"
        className="px-4 py-6 text-sm text-slate-500 sm:px-6"
      >
        Loading…
      </div>
    );
  return <IntegrationsView data={query.data} />;
}
