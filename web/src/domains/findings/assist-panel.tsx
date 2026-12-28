// Port of src/features/findings/finding-assist-panel.tsx.
import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { action, ApiError, formObject, redirectOnAuthError } from "@/lib/api";
import { errorText, field, refreshEngagementQueries } from "./ui";

export const aiConfirmation =
  "I confirm this data may be sent to the configured AI provider";

type FindingAssistState = {
  draft?: string;
  field?: string | null;
  error?: string;
  message?: string;
};

const actions = [
  { value: "remediation", label: "Draft remediation" },
  { value: "executive", label: "Executive rewrite" },
  { value: "reproduction", label: "Expand reproduction" },
  { value: "scanner_summary", label: "Scanner summary" },
  { value: "executive_summary", label: "Engagement executive summary" },
  { value: "grammar", label: "Grammar pass" },
  { value: "translate", label: "Translate executive" },
  { value: "vision_caption", label: "Vision caption" },
] as const;

export function FindingAssistPanel({
  engagementId,
  findingId,
  images,
  canEditContent = true,
}: {
  engagementId: string;
  findingId: string;
  images: Array<{ id: string; name: string }>;
  canEditContent?: boolean;
}) {
  const queryClient = useQueryClient();
  const [purpose, setPurpose] = useState("remediation");
  const [state, setState] = useState<FindingAssistState>({});
  const [pending, setPending] = useState(false);
  const [intelError, setIntelError] = useState<string | null>(null);
  const [intelPending, setIntelPending] = useState(false);
  const [acceptError, setAcceptError] = useState<string | null>(null);
  const [acceptMessage, setAcceptMessage] = useState<string | null>(null);
  const [acceptPending, setAcceptPending] = useState(false);
  const requestInFlight = useRef(false);
  const acceptInFlight = useRef(false);
  const intelInFlight = useRef(false);
  const base = `/api/app/findings/findings/${encodeURIComponent(findingId)}`;

  async function request(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (requestInFlight.current || pending) return;
    requestInFlight.current = true;
    setPending(true);
    setAcceptMessage(null);
    setAcceptError(null);
    try {
      const result = await action<FindingAssistState>(
        `${base}/assist`,
        formObject(event.currentTarget),
      );
      setState(result.data ?? {});
    } catch (error) {
      if (redirectOnAuthError(error)) return;
      setState({ error: errorText(error) });
    } finally {
      requestInFlight.current = false;
      setPending(false);
    }
  }

  async function accept(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (acceptInFlight.current || acceptPending) return;
    acceptInFlight.current = true;
    setAcceptPending(true);
    setAcceptError(null);
    setAcceptMessage(null);
    const targetField = state.field;
    try {
      await action(`${base}/assist/accept`, formObject(event.currentTarget));
      setState({});
      setAcceptMessage(
        targetField ? `Draft accepted into ${targetField}.` : "Draft accepted.",
      );
      await refreshEngagementQueries(queryClient);
    } catch (error) {
      if (redirectOnAuthError(error)) return;
      setAcceptError(errorText(error));
    } finally {
      acceptInFlight.current = false;
      setAcceptPending(false);
    }
  }

  async function enrich() {
    if (intelInFlight.current || intelPending) return;
    intelInFlight.current = true;
    setIntelPending(true);
    setIntelError(null);
    try {
      const result = await action<{ error?: string }>(`${base}/enrich-intel`, {
        engagementId,
      });
      if (result.data?.error) setIntelError(result.data.error);
      await refreshEngagementQueries(queryClient);
    } catch (error) {
      if (redirectOnAuthError(error)) return;
      setIntelError(
        error instanceof ApiError
          ? error.message
          : "Enrichment failed. Try again in a moment.",
      );
    } finally {
      intelInFlight.current = false;
      setIntelPending(false);
    }
  }

  return (
    <details className="rounded-lg border p-4">
      <summary className="cursor-pointer font-medium">
        AI assist and intel
      </summary>
      <div className="mt-3 space-y-3">
        <form onSubmit={request} className="space-y-2">
          <input type="hidden" name="engagementId" value={engagementId} />
          <input type="hidden" name="findingId" value={findingId} />
          <label className="block text-sm font-medium">
            Action
            <select
              className={field}
              name="action"
              value={purpose}
              onChange={(event) => setPurpose(event.target.value)}
            >
              {actions.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>
          {purpose === "vision_caption" && (
            <label className="block text-sm font-medium">
              Evidence image to send
              <select
                className={field}
                name="evidenceId"
                required
                defaultValue=""
              >
                <option value="" disabled>
                  {images.length
                    ? "Select an image"
                    : "No accessible linked images"}
                </option>
                {images.map((image) => (
                  <option key={image.id} value={image.id}>
                    {image.name}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label className="block text-sm font-medium">
            Confirmation
            <input
              className={field}
              name="confirmation"
              required
              placeholder={aiConfirmation}
            />
          </label>
          <p className="text-xs text-slate-500">
            Type exactly: {aiConfirmation}
          </p>
          <Button type="submit" size="sm" disabled={pending}>
            {pending ? "Generating…" : "Generate untrusted draft"}
          </Button>
        </form>
        {state.error ? (
          <p role="alert" className="text-sm text-red-700">
            {state.error}
          </p>
        ) : null}
        {acceptMessage ? (
          <p role="status" className="text-sm text-emerald-800">
            {acceptMessage}
          </p>
        ) : null}
        {state.draft ? (
          <div className="space-y-2 rounded border bg-muted p-3">
            <p className="text-xs font-medium uppercase tracking-wide text-slate-500">
              Untrusted draft
              {state.field ? ` → ${state.field}` : ""}
            </p>
            <pre className="whitespace-pre-wrap text-sm">{state.draft}</pre>
            {canEditContent && state.field && state.field !== "caption" ? (
              <form onSubmit={accept}>
                <input type="hidden" name="engagementId" value={engagementId} />
                <input type="hidden" name="findingId" value={findingId} />
                <input type="hidden" name="field" value={state.field} />
                <input type="hidden" name="draft" value={state.draft} />
                <Button type="submit" size="sm" disabled={acceptPending}>
                  Accept into {state.field}
                </Button>
                {acceptError ? (
                  <p role="alert" className="mt-2 text-sm text-red-700">
                    {acceptError}
                  </p>
                ) : null}
              </form>
            ) : (
              <p className="text-xs text-slate-500">
                {state.field === "caption"
                  ? "Copy this caption into an evidence note manually."
                  : state.field
                    ? "Copy this draft manually (finding content is read-only in this status)."
                    : "Copy this summary manually."}
              </p>
            )}
          </div>
        ) : null}
        <Button
          type="button"
          size="sm"
          variant="secondary"
          disabled={intelPending}
          onClick={() => void enrich()}
        >
          {intelPending ? "Enriching…" : "Enrich EPSS / KEV / Exploit-DB"}
        </Button>
        {intelError ? (
          <p role="alert" className="text-sm text-red-700">
            {intelError}
          </p>
        ) : null}
      </div>
    </details>
  );
}
