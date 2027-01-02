// Port of src/app/(auth)/sign-in/page.tsx + sign-in-form.tsx.
import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { sessionQueryKey } from "@/lib/session";
import {
  AUTH_BASE,
  authClient,
  authNavigation,
  isSafeAuthRedirect,
} from "./auth-client";
import {
  invitationTokenFromPath,
  ORGANISATION_SLUG_PATTERN,
  SAML_PATH_PREFIX,
  SECOND_FACTOR_REQUIRED_ERROR,
  SECOND_FACTOR_REQUIRED_MESSAGE,
  SSO_DISCOVER_PATH,
  SSO_ERROR_METHOD,
  SSO_FAILED_ERROR,
  SSO_FAILED_MESSAGE,
  SSO_TWO_FACTOR_MESSAGE,
} from "./two-factor";
import { useAuthConfig, type PublicAuthProvider } from "./use-auth-config";

export function initialSignInError(search: URLSearchParams) {
  const code = search.get("error");
  if (code === SECOND_FACTOR_REQUIRED_ERROR)
    return search.get("method") === SSO_ERROR_METHOD
      ? SSO_TWO_FACTOR_MESSAGE
      : SECOND_FACTOR_REQUIRED_MESSAGE;
  if (code === SSO_FAILED_ERROR) return SSO_FAILED_MESSAGE;
  if (code === "session_revoked")
    return "An administrator signed you out of this organisation. Sign in again to continue.";
  if (code === "USER_DISABLED")
    return "This account has been disabled. Contact an administrator.";
  if (code === "BANNED_USER")
    return "This account has been suspended. Contact an administrator.";
  return "";
}

export function initialSignInNotice(search: URLSearchParams) {
  if (search.get("reason") === "idle")
    return "Your session ended after a period of inactivity. Sign in again to continue.";
  return "";
}

const field =
  "h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]";

export default function SignInPage() {
  usePageTitle("Sign in");
  const [search] = useSearchParams();
  const config = useAuthConfig();
  // SIGN_UP_MODE is read server-side in the Next page, so never guess it:
  // the sign-up prompt and provider buttons wait for /auth-config (the
  // email form itself renders immediately).
  const mode = config.data?.signUpMode;
  const next = search.get("next");
  const nextPath = typeof next === "string" ? safeInternalPath(next, "") : "";
  const signUpHref = nextPath
    ? `/sign-up?next=${encodeURIComponent(nextPath)}`
    : "/sign-up";
  return (
    <div className="w-full max-w-sm">
      <h2 className="text-2xl font-semibold tracking-[-0.02em]">
        Welcome back
      </h2>
      <p className="mt-2 text-sm text-slate-600">
        {invitationTokenFromPath(nextPath)
          ? "Sign in or create an account to accept your invitation. Use the email address it was sent to."
          : "Sign in to continue to your organisation."}
      </p>
      <SignInForm providers={config.data?.providers ?? []} />
      {mode === undefined || mode === "closed" ? null : (
        <p className="mt-6 text-center text-sm text-slate-500">
          {mode === "invite" ? "Invited to DingoDocs?" : "New to DingoDocs?"}{" "}
          <Link
            to={signUpHref}
            className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline"
          >
            Create an account
          </Link>
        </p>
      )}
    </div>
  );
}

export function SignInForm({ providers }: { providers: PublicAuthProvider[] }) {
  const [search] = useSearchParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(() => initialSignInError(search));
  const notice = initialSignInNotice(search);
  const [ssoOpen, setSsoOpen] = useState(false);
  const [ssoIdentifier, setSsoIdentifier] = useState("");
  const [pending, setPending] = useState(false);
  const [magicSent, setMagicSent] = useState(false);
  const inFlight = useRef(false);
  const callbackURL = safeInternalPath(search.get("next"));

  async function finish() {
    queryClient.removeQueries({ queryKey: sessionQueryKey });
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    let keepPending = false;
    try {
      const result = await authClient.signIn.email({
        email,
        password,
        callbackURL,
      });
      if (result.error) {
        setError(
          result.error.code === "EMAIL_NOT_VERIFIED"
            ? "Email not verified. Check your inbox for a new verification link. If none arrives, ask your administrator to check mail delivery."
            : (result.error.message ?? "Unable to sign in"),
        );
        return;
      }
      if ("twoFactorRedirect" in result.data) {
        // authClient already navigated to the two-factor challenge page.
        keepPending = true;
        return;
      }
      const redirected = Boolean(
        result.data.redirect &&
        result.data.url &&
        isSafeAuthRedirect(result.data.url),
      );
      keepPending = true;
      await finish();
      if (!redirected) navigate(callbackURL, { replace: true });
    } catch {
      setError("Unable to reach the sign-in service. Try again.");
    } finally {
      if (!keepPending) {
        inFlight.current = false;
        setPending(false);
      }
    }
  }

  async function sendMagicLink() {
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    try {
      const result = await authClient.signIn.magicLink({ email, callbackURL });
      if (result.error) {
        setError(result.error.message ?? "Unable to send sign-in link");
        return;
      }
      setMagicSent(true);
    } catch {
      setError("Unable to send sign-in link. Check your connection and retry.");
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  async function signInWithProvider(provider: PublicAuthProvider) {
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    let keepPending = false;
    try {
      const result = await authClient.signIn.social({
        provider: provider.id,
        callbackURL,
      });
      if (result.error) {
        setError(
          result.error.message ?? `Unable to sign in with ${provider.label}`,
        );
        return;
      }
      if (!(
        result.data?.redirect &&
        result.data.url &&
        isSafeAuthRedirect(result.data.url)
      )) {
        setError(`Unable to sign in with ${provider.label}`);
        return;
      }
      keepPending = true;
    } catch {
      setError(`Unable to sign in with ${provider.label}. Try again.`);
    } finally {
      if (!keepPending) {
        inFlight.current = false;
        setPending(false);
      }
    }
  }

  async function signInWithSso(event: FormEvent | KeyboardEvent) {
    event.preventDefault();
    if (inFlight.current || pending) return;
    const value = ssoIdentifier.trim().toLowerCase();
    setError("");
    if (value.includes("@")) {
      inFlight.current = true;
      setPending(true);
      let navigating = false;
      try {
        const result = await authClient.$fetch<{ url: string }>(
          SSO_DISCOVER_PATH,
          { method: "POST", body: { email: value, callbackURL } },
        );
        if (
          result.error ||
          !result.data?.url ||
          !isSafeAuthRedirect(result.data.url)
        ) {
          setError(SSO_FAILED_MESSAGE);
          return;
        }
        navigating = true;
        authNavigation.navigate(result.data.url);
      } catch {
        setError(SSO_FAILED_MESSAGE);
      } finally {
        if (!navigating) {
          inFlight.current = false;
          setPending(false);
        }
      }
      return;
    }
    if (!ORGANISATION_SLUG_PATTERN.test(value)) {
      setError("Enter your work email or your organisation's SSO name.");
      return;
    }
    inFlight.current = true;
    setPending(true);
    const url = new URL(
      `${AUTH_BASE}${SAML_PATH_PREFIX}/${encodeURIComponent(value)}/login`,
      window.location.origin,
    );
    url.searchParams.set("callbackURL", callbackURL);
    authNavigation.navigate(url.toString());
  }

  async function signInWithPasskey() {
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    let keepPending = false;
    try {
      const result = await authClient.signIn.passkey();
      if (result.error) {
        setError(result.error.message ?? "Unable to sign in with a passkey");
        return;
      }
      keepPending = true;
      await finish();
      navigate(callbackURL);
    } catch {
      setError("Passkey sign-in was cancelled or could not be completed.");
    } finally {
      if (!keepPending) {
        inFlight.current = false;
        setPending(false);
      }
    }
  }

  return (
    <form onSubmit={submit} className="mt-7 space-y-4">
      <label className="block">
        <span className="mb-1.5 block text-sm font-medium">Email</span>
        <input
          required
          autoComplete="email"
          type="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          className={field}
        />
      </label>
      <div className="block">
        <div className="mb-1.5 flex items-center justify-between text-sm font-medium">
          <label htmlFor="sign-in-password">Password</label>
          <Link
            to="/forgot-password"
            className="text-[var(--harbour-700)] hover:underline"
          >
            Forgot password?
          </Link>
        </div>
        <input
          id="sign-in-password"
          required
          autoComplete="current-password"
          type="password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          className={field}
        />
      </div>
      {notice && !error ? (
        <p
          role="status"
          className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900"
        >
          {notice}
        </p>
      ) : null}
      {error ? (
        <p
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
        >
          {error}
        </p>
      ) : null}
      {magicSent ? (
        <p
          role="status"
          className="rounded-md border border-blue-200 bg-blue-50 px-3 py-2 text-sm text-blue-800"
        >
          Check your email for a short-lived sign-in link.
        </p>
      ) : null}
      <Button className="w-full" size="lg" disabled={pending}>
        {pending ? "Signing in…" : "Sign in"}
      </Button>
      <div className="flex items-center gap-3 text-xs text-slate-500">
        <span className="h-px flex-1 bg-[var(--border)]" />
        or
        <span className="h-px flex-1 bg-[var(--border)]" />
      </div>
      <Button
        type="button"
        variant="secondary"
        className="w-full"
        size="lg"
        onClick={sendMagicLink}
        disabled={pending || !email}
      >
        Email me a sign-in link
      </Button>
      <Button
        type="button"
        variant="secondary"
        className="w-full"
        size="lg"
        onClick={signInWithPasskey}
        disabled={pending}
      >
        Sign in with a passkey
      </Button>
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
              className={field}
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
    </form>
  );
}
