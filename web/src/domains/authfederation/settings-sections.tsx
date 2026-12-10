/**
 * SCIM and SAML service-provider parts of the settings page
 * (src/app/(app)/settings/page.tsx + settings-forms.tsx: ScimTokenForm,
 * ScimDomainsForm, SamlServiceProviderDetails). platform owns /settings
 * and renders <ScimSettingsSection> and <SamlServiceProviderSection>; the
 * SSO policy form (saveSsoPolicyAction) stays with platform.
 * Texts, labels and the ConfirmButton dialog are unchanged.
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { action, api, ApiError } from "@/lib/api";

const field = "h-10 w-full rounded-md border bg-paper px-3 text-sm";

/** SettingsSecretState */
export type SettingsSecretState = {
  error?: string;
  secret?: string;
  message?: string;
};

export type ScimDomainView = {
  domain: string;
  verified: boolean;
  txtName: string;
  txtValue: string;
};

export type FederationSettings = {
  scimDomains: ScimDomainView[];
  samlServiceProvider: {
    entityId: string;
    metadataUrl: string;
    acsUrl: string;
    loginUrl: string;
  };
};

export const federationSettingsKey = ["authfederation", "settings"] as const;

export function useFederationSettings() {
  return useQuery({
    queryKey: federationSettingsKey,
    queryFn: () =>
      api<FederationSettings>("/api/app/authfederation/settings"),
  });
}

export function Result({ state }: { state: SettingsSecretState }) {
  if (!state.error && !state.message && !state.secret) return null;
  return (
    <div
      role={state.error ? "alert" : "status"}
      className={`mt-3 rounded-md border p-3 text-sm ${state.error ? "border-red-200 bg-red-50 text-red-800" : "border-amber-200 bg-amber-50 text-slate-800"}`}
    >
      <p>{state.error ?? state.message}</p>
      {state.secret ? (
        <textarea
          readOnly
          aria-label="One-time secret"
          className="mt-2 w-full rounded border bg-white p-2 font-mono text-xs"
          rows={3}
          value={state.secret}
        />
      ) : null}
    </div>
  );
}

/** useActionState replacement: POST the action, keep its state. */
function useSettingsAction(path: string, fallback: string) {
  const queryClient = useQueryClient();
  const [state, setState] = useState<SettingsSecretState>({});
  const mutation = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      action<SettingsSecretState>(path, body),
    onSuccess: (result) => {
      setState(result.data ?? {});
      void queryClient.invalidateQueries({ queryKey: federationSettingsKey });
    },
    onError: (error) =>
      setState({
        error: error instanceof ApiError ? error.message : fallback,
      }),
  });
  return { state, run: mutation.mutate, pending: mutation.isPending };
}

export function ScimTokenForm() {
  const { state, run, pending } = useSettingsAction(
    "/api/app/authfederation/create-scim-token",
    "Could not create SCIM token",
  );
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        run({});
      }}
    >
      <Button disabled={pending}>
        {pending ? "Creating…" : "Create SCIM token"}
      </Button>
      <Result state={state} />
    </form>
  );
}

function ScimDomainRow({ entry }: { entry: ScimDomainView }) {
  const verify = useSettingsAction(
    "/api/app/authfederation/verify-scim-domain",
    "Could not verify SCIM domain",
  );
  const remove = useSettingsAction(
    "/api/app/authfederation/remove-scim-domain",
    "Could not remove SCIM domain",
  );
  return (
    <li className="rounded-md border p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium">{entry.domain}</span>
        <span
          className={`rounded px-2 py-0.5 text-xs ${entry.verified ? "bg-emerald-50 text-emerald-800" : "bg-amber-50 text-amber-800"}`}
        >
          {entry.verified ? "Verified" : "Pending verification"}
        </span>
      </div>
      {entry.verified ? null : (
        <dl className="mt-2 grid gap-1 text-xs">
          <dt className="text-slate-500">TXT record name</dt>
          <dd className="break-all font-mono">{entry.txtName}</dd>
          <dt className="text-slate-500">TXT record value</dt>
          <dd className="break-all font-mono">{entry.txtValue}</dd>
        </dl>
      )}
      <div className="mt-3 flex gap-2">
        {entry.verified ? null : (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              verify.run({ domain: entry.domain });
            }}
          >
            <input type="hidden" name="domain" value={entry.domain} />
            <Button size="sm" disabled={verify.pending}>
              {verify.pending ? "Verifying…" : "Verify"}
            </Button>
          </form>
        )}
        <form
          onSubmit={(event) => {
            event.preventDefault();
            remove.run({ domain: entry.domain });
          }}
        >
          <input type="hidden" name="domain" value={entry.domain} />
          <ConfirmButton
            disabled={remove.pending}
            title={`Remove ${entry.domain}?`}
            description="SCIM provisioning stops trusting this domain. You will need to verify it again to re-add it."
            confirmLabel="Remove domain"
          >
            {remove.pending ? "Removing…" : "Remove"}
          </ConfirmButton>
        </form>
      </div>
      <Result state={verify.state} />
      <Result state={remove.state} />
    </li>
  );
}

export function ScimDomainsForm({ domains }: { domains: ScimDomainView[] }) {
  const { state, run, pending } = useSettingsAction(
    "/api/app/authfederation/add-scim-domain",
    "Could not add SCIM domain",
  );
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    run({ domain: new FormData(form).get("domain") });
    // React 19 resets an uncontrolled form after its action runs.
    form.reset();
  }
  return (
    <div className="space-y-3">
      {domains.length ? (
        <ul className="space-y-2">
          {domains.map((entry) => (
            <ScimDomainRow key={entry.domain} entry={entry} />
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-500">
          No domains yet. SCIM can&apos;t create users until a domain is
          verified.
        </p>
      )}
      <form onSubmit={submit} className="flex gap-2">
        <input
          className={`${field} min-w-0 flex-1`}
          name="domain"
          required
          placeholder="example.com"
          aria-label="Email domain"
        />
        <Button disabled={pending}>{pending ? "Adding…" : "Add domain"}</Button>
      </form>
      <Result state={state} />
    </div>
  );
}

function CopyField({ label, value }: { label: string; value: string }) {
  return (
    <label className="block text-sm font-medium">
      {label}
      <input
        className={`${field} mt-1 font-mono text-xs`}
        readOnly
        value={value}
        onFocus={(event) => event.currentTarget.select()}
      />
    </label>
  );
}

export function SamlServiceProviderDetails({
  urls,
}: {
  urls: FederationSettings["samlServiceProvider"];
}) {
  return (
    <div className="space-y-3 rounded-md border bg-muted/40 p-3">
      <p className="text-sm text-slate-600">
        Give these to your identity provider. The entity ID is also the audience
        your IdP must put in each assertion.
      </p>
      <CopyField label="SP entity ID (audience)" value={urls.entityId} />
      <CopyField label="ACS URL (HTTP-POST)" value={urls.acsUrl} />
      <CopyField label="SP metadata URL" value={urls.metadataUrl} />
      <CopyField
        label="Sign-in URL for this organisation"
        value={urls.loginUrl}
      />
    </div>
  );
}

/** The "SCIM 2.0" settings card (page.tsx section), self-loading. */
export function ScimSettingsSection() {
  const settings = useFederationSettings();
  return (
    <section className="rounded-xl border bg-paper p-5">
      <h2 className="font-semibold">SCIM 2.0</h2>
      <p className="mt-1 text-sm text-slate-500">
        Bearer token is hashed at rest (SHA-256) and shown once. Endpoints
        live under /api/scim/v2/Users and /api/scim/v2/Groups.
      </p>
      <div className="mt-4">
        <ScimTokenForm />
      </div>
      <h3 className="mt-6 text-sm font-semibold">Verified domains</h3>
      <p className="mt-1 text-sm text-slate-500">
        SCIM only creates users whose email domain this organisation has
        verified with a DNS TXT record.
      </p>
      <div className="mt-3">
        <ScimDomainsForm domains={settings.data?.scimDomains ?? []} />
      </div>
    </section>
  );
}

/**
 * The SP details inside the "Per-organisation SSO" card. platform renders
 * the card heading/description and its SsoPolicyForm around this.
 */
export function SamlServiceProviderSection() {
  const settings = useFederationSettings();
  if (!settings.data) return null;
  return (
    <SamlServiceProviderDetails urls={settings.data.samlServiceProvider} />
  );
}
