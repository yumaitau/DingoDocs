/**
 * Federation controls of the sign-in form (src/app/(auth)/sign-in/
 * sign-in-form.tsx): "Continue with <provider>" buttons and the
 * "Sign in with SSO" disclosure. auth-core's sign-in page renders
 * <FederatedSignIn> below the passkey button and passes its shared
 * pending/error state, so labels, roles and ids stay identical.
 */
import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { api, ApiError } from "@/lib/api";
import { AUTH_BASE, SSO_DISCOVER_PATH, SSO_FAILED_MESSAGE, ssoTarget } from "./saml-paths";

export type PublicAuthProvider = {
  id: string;
  label: string;
  protocol: "social" | "oauth2";
};

export const providersQueryKey = ["authfederation", "providers"] as const;

/** GET /api/app/authfederation/providers (publicAuthProviders()). */
export function usePublicAuthProviders() {
  return useQuery({
    queryKey: providersQueryKey,
    queryFn: () =>
      api<PublicAuthProvider[]>("/api/app/authfederation/providers"),
    staleTime: 60_000,
  });
}

/** authClient.signIn.social({ provider, callbackURL }) */
export async function signInSocial(provider: string, callbackURL: string) {
  const result = await api<{ url: string; redirect: boolean }>(
    `${AUTH_BASE}/sign-in/social`,
    { method: "POST", body: { provider, callbackURL } },
  );
  if (result?.url && result.redirect) window.location.assign(result.url);
  return result;
}

type Props = {
  callbackURL: string;
  pending: boolean;
  setPending: (pending: boolean) => void;
  setError: (error: string) => void;
  /** Override the provider list (tests); defaults to the server's. */
  providers?: PublicAuthProvider[];
};

export function FederatedSignIn({
  callbackURL,
  pending,
  setPending,
  setError,
  providers: providedList,
}: Props) {
  const query = usePublicAuthProviders();
  const providers = providedList ?? query.data ?? [];
  const [ssoOpen, setSsoOpen] = useState(false);
  const [ssoIdentifier, setSsoIdentifier] = useState("");

  async function signInWithProvider(provider: PublicAuthProvider) {
    setPending(true);
    setError("");
    try {
      await signInSocial(provider.id, callbackURL);
    } catch (error) {
      // Better Auth error bodies ({message, code}) became result.error.
      if (error instanceof ApiError && error.status > 0)
        setError(error.message || `Unable to sign in with ${provider.label}`);
      else setError(`Unable to sign in with ${provider.label}. Try again.`);
    } finally {
      setPending(false);
    }
  }

  // Organisation slug goes straight to its login endpoint. An email is
  // resolved by the server, whose answer is the same opaque continue URL
  // whether or not the domain uses SSO.
  async function signInWithSso(event: FormEvent | React.KeyboardEvent) {
    event.preventDefault();
    setError("");
    const target = ssoTarget(ssoIdentifier, callbackURL, window.location.origin);
    if (target.kind === "invalid") {
      setError(target.message);
      return;
    }
    setPending(true);
    if (target.kind === "login") {
      window.location.assign(target.url);
      return;
    }
    let navigating = false;
    try {
      const result = await api<{ url?: string }>(
        `${AUTH_BASE}${SSO_DISCOVER_PATH}`,
        { method: "POST", body: { email: target.email, callbackURL } },
      );
      if (!result?.url) {
        setError(SSO_FAILED_MESSAGE);
        return;
      }
      navigating = true;
      window.location.assign(result.url);
    } catch {
      setError(SSO_FAILED_MESSAGE);
    } finally {
      if (!navigating) setPending(false);
    }
  }

  return (
    <>
      {providers.map((provider) => (
        <Button
          key={provider.id}
          type="button"
          variant="secondary"
          className="w-full"
          size="lg"
          onClick={() => signInWithProvider(provider)}
          disabled={pending}
        >
          Continue with {provider.label}
        </Button>
      ))}
      <Button
        type="button"
        variant="secondary"
        className="w-full"
        size="lg"
        onClick={() => setSsoOpen((open) => !open)}
        disabled={pending}
        aria-expanded={ssoOpen}
        aria-controls="sso-sign-in"
      >
        Sign in with SSO
      </Button>
      {ssoOpen ? (
        <div id="sso-sign-in" className="space-y-2 rounded-md border p-3">
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium">
              Work email or organisation SSO name
            </span>
            <input
              autoComplete="email"
              value={ssoIdentifier}
              onChange={(event) => setSsoIdentifier(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") void signInWithSso(event);
              }}
              placeholder="you@company.com or acme-1a2b3c"
              className="h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]"
            />
          </label>
          <Button
            type="button"
            className="w-full"
            onClick={signInWithSso}
            disabled={pending || !ssoIdentifier.trim()}
          >
            Continue with SSO
          </Button>
        </div>
      ) : null}
    </>
  );
}
