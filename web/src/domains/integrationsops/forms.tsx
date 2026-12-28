// Port of src/app/(app)/integrations/integration-forms.tsx. Visible text,
// placeholders, labels and roles are unchanged (tests/e2e/auth.spec.ts and
// tests/testerarmy/integrations-evidence.e2e.ts select by them).
import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { action, ApiError, formObject, redirectOnAuthError } from "@/lib/api";
import { apiKeyDateBounds } from "./key-lifetime";

const field = "h-10 w-full rounded-md border bg-paper px-3 text-sm";

export type SecretActionState = {
  secret?: string;
  message?: string;
  error?: string;
};

export const integrationsQueryKey = [
  "integrationsops",
  "integrations",
] as const;

const base = "/api/app/integrationsops";

export function Result({ state }: { state: SecretActionState }) {
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "failed">(
    "idle",
  );
  useEffect(() => {
    setCopyStatus("idle");
  }, [state.secret]);
  if (!state.error && !state.message && !state.secret) return null;

  async function copySecret() {
    if (!state.secret) return;
    try {
      await navigator.clipboard.writeText(state.secret);
      setCopyStatus("copied");
    } catch {
      setCopyStatus("failed");
    }
  }

  return (
    <div
      role={state.error ? "alert" : "status"}
      className={`mt-3 rounded-md border p-3 text-sm ${state.error ? "border-red-200 bg-red-50 text-red-800" : "border-amber-200 bg-amber-50 text-slate-800"}`}
    >
      <p>{state.error ?? state.message}</p>
      {state.secret ? (
        <div className="mt-2 space-y-2">
          <textarea
            readOnly
            aria-label="One-time secret or untrusted draft"
            value={state.secret}
            className="min-h-20 w-full rounded border bg-white p-2 font-mono text-xs"
            onFocus={(event) => event.currentTarget.select()}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => void copySecret()}
            >
              {copyStatus === "copied" ? "Copied" : "Copy"}
            </Button>
            {copyStatus === "failed" ? (
              <span className="text-xs text-red-700">
                Could not copy automatically. Select the value above to copy
                manually.
              </span>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}

/**
 * useActionState replacement: posts the form to the action endpoint and
 * keeps the returned state. Transport failures become {error} with the
 * same fallback the server action used.
 */
export function useSecretAction(path: string, fallback: string) {
  const queryClient = useQueryClient();
  const [state, setState] = useState<SecretActionState>({});
  const inFlight = useRef(false);
  const submittedForm = useRef<HTMLFormElement | null>(null);
  const mutation = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      action<SecretActionState>(`${base}/${path}`, body),
    onSuccess: (result) => {
      const next = result.data ?? {};
      setState(next);
      if (!next.error) {
        submittedForm.current?.reset();
      }
      void queryClient.invalidateQueries({ queryKey: integrationsQueryKey });
    },
    onError: (error) => {
      if (redirectOnAuthError(error)) return;
      setState({
        error:
          error instanceof ApiError && error.status < 500
            ? error.message
            : fallback,
      });
    },
    onSettled: () => {
      inFlight.current = false;
      submittedForm.current = null;
    },
  });
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || mutation.isPending) return;
    inFlight.current = true;
    submittedForm.current = event.currentTarget;
    mutation.mutate(formObject(event.currentTarget));
  }
  return { state, pending: mutation.isPending, onSubmit };
}

function Form({
  onSubmit,
  className,
  children,
}: {
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  className?: string;
  children: ReactNode;
}) {
  return (
    <form onSubmit={onSubmit} className={className}>
      {children}
    </form>
  );
}

export function ApiKeyForm({
  scopes,
  defaultDays,
  maxDays,
}: {
  scopes: string[];
  defaultDays: number;
  maxDays: number;
}) {
  const { state, pending, onSubmit } = useSecretAction(
    "create-api-key",
    "Could not create API key",
  );
  const expiryBounds = apiKeyDateBounds();
  return (
    <Form onSubmit={onSubmit} className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <input
          className={field}
          name="name"
          required
          placeholder="Credential name"
        />
        <select className={field} name="kind" defaultValue="personal">
          <option value="personal">Personal access token</option>
          <option value="service">Service account</option>
        </select>
        <div className="sm:col-span-2">
          <input
            className={field}
            name="serviceAccountName"
            placeholder="Service account name (if applicable)"
            aria-describedby="service-account-name-hint"
          />
          <p
            id="service-account-name-hint"
            className="mt-1 text-xs text-slate-600"
          >
            Use an existing name to add a key to that account, for example when
            rotating.
          </p>
        </div>
        <div>
          <input
            className={field}
            name="expiresAt"
            type="date"
            min={expiryBounds.min}
            max={expiryBounds.max}
            aria-label="Expiry date"
            aria-describedby="api-key-expiry-hint"
          />
          <p id="api-key-expiry-hint" className="mt-1 text-xs text-slate-600">
            Optional. Defaults to {defaultDays} days; the maximum is {maxDays}{" "}
            days.
          </p>
        </div>
      </div>
      <fieldset>
        <legend className="text-sm font-medium">Scopes</legend>
        <div className="mt-2 grid gap-2 sm:grid-cols-2">
          {scopes.map((scope) => (
            <label key={scope} className="flex items-center gap-2 text-xs">
              <input type="checkbox" name="scopes" value={scope} /> {scope}
            </label>
          ))}
        </div>
      </fieldset>
      <Button disabled={pending}>
        {pending ? "Creating…" : "Create credential"}
      </Button>
      <Result state={state} />
    </Form>
  );
}

export function WebhookForm() {
  const { state, pending, onSubmit } = useSecretAction(
    "create-webhook",
    "Could not create webhook",
  );
  return (
    <Form onSubmit={onSubmit} className="space-y-3">
      <input
        className={field}
        name="name"
        required
        placeholder="Webhook name"
      />
      <input
        className={field}
        name="url"
        type="url"
        required
        placeholder="https://receiver.example/hooks/dingodocs"
      />
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" name="events" value="*" defaultChecked /> All
        events
      </label>
      <Button disabled={pending}>
        {pending ? "Creating…" : "Create webhook"}
      </Button>
      <Result state={state} />
    </Form>
  );
}

export function RotateWebhookForm({ webhookId }: { webhookId: string }) {
  const { state, pending, onSubmit } = useSecretAction(
    "rotate-webhook",
    "Could not rotate webhook secret",
  );
  return (
    <Form onSubmit={onSubmit}>
      <input type="hidden" name="webhookId" value={webhookId} />
      <ConfirmButton
        disabled={pending}
        title="Rotate webhook secret?"
        description="A new signing secret will be issued. The previous secret remains valid for 24 hours so you can update your receiver without downtime."
        confirmLabel="Rotate secret"
      >
        Rotate secret
      </ConfirmButton>
      <Result state={state} />
    </Form>
  );
}

export function NotificationChannelForm({
  providers,
}: {
  providers: string[];
}) {
  const { state, pending, onSubmit } = useSecretAction(
    "create-notification-channel",
    "Could not create channel",
  );
  return (
    <Form onSubmit={onSubmit} className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <input
          className={field}
          name="name"
          required
          placeholder="Channel name"
        />
        <select className={field} name="provider">
          {providers.map((provider) => (
            <option key={provider}>{provider}</option>
          ))}
        </select>
        <input
          className={`${field} sm:col-span-2`}
          name="url"
          type="url"
          placeholder="Webhook URL for Teams, Slack, Discord, generic"
        />
        <input
          className={field}
          name="to"
          type="email"
          placeholder="SMTP recipient"
        />
        <input
          className={field}
          name="userId"
          placeholder="User UUID for in-app"
        />
      </div>
      <Button disabled={pending}>
        {pending ? "Creating…" : "Create channel"}
      </Button>
      <Result state={state} />
    </Form>
  );
}

export function AiConfigurationForm({ providers }: { providers: string[] }) {
  const { state, pending, onSubmit } = useSecretAction(
    "configure-ai",
    "Could not configure AI",
  );
  return (
    <Form onSubmit={onSubmit} className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <select className={field} name="provider">
          {providers.map((provider) => (
            <option key={provider}>{provider}</option>
          ))}
        </select>
        <input
          className={field}
          name="model"
          required
          placeholder="Provider model identifier"
        />
        <input
          className={field}
          name="baseUrl"
          type="url"
          placeholder="Optional provider base URL"
        />
        <input
          className={field}
          name="apiKey"
          type="password"
          autoComplete="off"
          placeholder="Provider API key"
        />
      </div>
      <label className="flex items-center gap-2 text-sm">
        <input name="enabled" type="checkbox" /> Enable for this organisation
      </label>
      <Button disabled={pending}>
        {pending ? "Saving…" : "Save AI configuration"}
      </Button>
      <Result state={state} />
    </Form>
  );
}

export function AiDraftForm({ confirmation }: { confirmation: string }) {
  const { state, pending, onSubmit } = useSecretAction(
    "request-ai-draft",
    "Could not generate AI draft",
  );
  return (
    <Form onSubmit={onSubmit} className="space-y-3">
      <input
        className={field}
        name="purpose"
        required
        placeholder="Purpose, e.g. remediation wording"
      />
      <textarea
        className="min-h-28 w-full rounded-md border p-3 text-sm"
        name="prompt"
        required
        placeholder="Content to send to the configured provider"
      />
      <label className="flex items-start gap-2 text-sm">
        <input
          className="mt-1"
          type="checkbox"
          name="confirmation"
          value={confirmation}
          required
        />
        {confirmation}. The result will be stored as an untrusted draft.
      </label>
      <Button disabled={pending}>
        {pending ? "Generating…" : "Generate untrusted draft"}
      </Button>
      <Result state={state} />
    </Form>
  );
}
