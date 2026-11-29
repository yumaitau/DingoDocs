"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { authClient } from "@/lib/auth/client";
import { INVITATION_TOKEN_HEADER } from "@/lib/auth/invitation-token";

export function SignUpForm({
  next,
  invitationToken,
}: {
  /** Validated internal path to return to, such as an invitation. */
  next?: string;
  invitationToken?: string;
}) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [verificationSent, setVerificationSent] = useState(false);
  const [pending, setPending] = useState(false);
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError("");
    setVerificationSent(false);
    try {
      const data = new FormData(event.currentTarget);
      const result = await authClient.signUp.email({
        name: String(data.get("name")),
        email: String(data.get("email")),
        password: String(data.get("password")),
        callbackURL: next ?? "/onboarding",
        fetchOptions: invitationToken
          ? { headers: { [INVITATION_TOKEN_HEADER]: invitationToken } }
          : undefined,
      });
      if (result.error) {
        setError(result.error.message ?? "Unable to create account");
        return;
      }
      if (!result.data?.token) {
        setVerificationSent(true);
        return;
      }
      router.push(next ?? "/onboarding");
      router.refresh();
    } catch {
      setError("Unable to create account. Check your connection and retry.");
    } finally {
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
}: React.InputHTMLAttributes<HTMLInputElement> & {
  label: string;
  hint?: string;
}) {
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
