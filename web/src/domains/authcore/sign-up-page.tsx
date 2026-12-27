// Port of src/app/(auth)/sign-up/page.tsx + sign-up-form.tsx.
import { useQueryClient } from "@tanstack/react-query";
import {
  useRef,
  useState,
  type FormEvent,
  type InputHTMLAttributes,
} from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { sessionQueryKey } from "@/lib/session";
import { authClient } from "./auth-client";
import { INVITATION_TOKEN_HEADER, invitationTokenFromPath } from "./two-factor";
import { useAuthConfig } from "./use-auth-config";

export default function SignUpPage() {
  usePageTitle("Create account");
  const [search] = useSearchParams();
  const config = useAuthConfig();
  if (config.isPending)
    return (
      <div className="w-full max-w-sm">
        <div className="h-72 animate-pulse rounded-lg bg-muted" />
      </div>
    );
  const mode = config.data?.signUpMode ?? "open";
  const next = search.get("next");
  const nextPath = typeof next === "string" ? safeInternalPath(next, "") : "";
  const invitationToken = invitationTokenFromPath(nextPath);
  if (mode === "closed")
    return (
      <div className="w-full max-w-sm">
        <h2 className="text-2xl font-semibold tracking-[-0.02em]">
          Sign-up is disabled
        </h2>
        <p className="mt-2 text-sm text-slate-600">
          Accounts on this DingoDocs instance are created by an administrator.
          Ask yours for access.
        </p>
        <p className="mt-6 text-center text-sm text-slate-500">
          <Link
            to="/sign-in"
            className="font-medium text-[var(--harbour-700)] hover:underline"
          >
            Back to sign in
          </Link>
        </p>
      </div>
    );
  return (
    <div className="w-full max-w-sm">
      <h2 className="text-2xl font-semibold tracking-[-0.02em]">
        Create your account
      </h2>
      <p className="mt-2 text-sm text-slate-600">
        {mode === "invite" || invitationToken
          ? "Use the email address your invitation was sent to."
          : "Start a new DingoDocs organisation."}
      </p>
      {mode === "invite" && !invitationToken ? (
        <p className="mt-7 rounded-md border bg-paper px-3 py-2 text-sm text-slate-600">
          Open the invitation link from your email to create your account.
        </p>
      ) : (
        <SignUpForm
          next={nextPath || undefined}
          invitationToken={invitationToken}
        />
      )}
      <p className="mt-6 text-center text-sm text-slate-500">
        Already have an account?{" "}
        <Link
          to={
            nextPath
              ? `/sign-in?next=${encodeURIComponent(nextPath)}`
              : "/sign-in"
          }
          className="font-medium text-[var(--harbour-700)] hover:underline"
        >
          Sign in
        </Link>
      </p>
    </div>
  );
}

function SignUpForm({
  next,
  invitationToken,
}: {
  next?: string;
  invitationToken?: string;
}) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [error, setError] = useState("");
  const [verificationSent, setVerificationSent] = useState(false);
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || pending) return;
    inFlight.current = true;
    const form = event.currentTarget;
    setPending(true);
    setError("");
    setVerificationSent(false);
    try {
      const data = new FormData(form);
      const result = await authClient.signUp.email(
        {
          name: String(data.get("name")),
          email: String(data.get("email")),
          password: String(data.get("password")),
          callbackURL: next ?? "/onboarding",
        },
        invitationToken
          ? { [INVITATION_TOKEN_HEADER]: invitationToken }
          : undefined,
      );
      if (result.error) {
        setError(result.error.message ?? "Unable to create account");
        return;
      }
      if (!result.data?.token) {
        form.reset();
        setVerificationSent(true);
        return;
      }
      await queryClient.invalidateQueries({ queryKey: sessionQueryKey });
      navigate(next ?? "/onboarding");
    } catch {
      setError("Unable to create account. Check your connection and retry.");
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }
  return (
    <form onSubmit={submit} className="mt-7 space-y-4">
      <Field label="Full name" name="name" autoComplete="name" />
      <Field
        label="Work email"
        name="email"
        type="email"
        autoComplete="email"
      />
      <Field
        label="Password"
        name="password"
        type="password"
        minLength={14}
        maxLength={256}
        autoComplete="new-password"
        hint="At least 14 characters; known breached passwords are blocked."
      />
      {error ? (
        <p
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
        >
          {error}
        </p>
      ) : null}
      {verificationSent ? (
        <p
          role="status"
          className="rounded-md border border-blue-200 bg-blue-50 px-3 py-2 text-sm text-blue-800"
        >
          Account created. Check your email for a verification link before
          signing in.
        </p>
      ) : null}
      <Button className="w-full" size="lg" disabled={pending}>
        {pending ? "Creating account…" : "Create account"}
      </Button>
    </form>
  );
}

function Field({
  label,
  hint,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-sm font-medium">{label}</span>
      <input
        required
        className="h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]"
        {...props}
      />
      {hint ? (
        <span className="mt-1.5 block text-xs leading-5 text-slate-500">
          {hint}
        </span>
      ) : null}
    </label>
  );
}
