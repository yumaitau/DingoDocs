"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { authClient } from "@/lib/auth/client";

function ResetPasswordForm() {
  const search = useSearchParams();
  const [message, setMessage] = useState("");
  const [error, setError] = useState(() =>
    search.get("error") === "INVALID_TOKEN"
      ? "This reset link has expired or already been used. Request a new one."
      : "",
  );
  const [pending, setPending] = useState(false);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const formData = new FormData(form);
    const token = search.get("token");
    setError("");
    setMessage("");
    if (!token) {
      setError("This reset link is invalid or incomplete.");
      return;
    }
    const newPassword = String(formData.get("password"));
    if (newPassword !== String(formData.get("confirmPassword"))) {
      setError("Passwords do not match.");
      return;
    }
    setPending(true);
    try {
      const result = await authClient.resetPassword({
        token,
        newPassword,
      });
      if (result.error) {
        setError(result.error.message ?? "Could not change your password.");
        return;
      }
      form.reset();
      setMessage("Password changed. You can now sign in.");
    } catch {
      setError(
        "Could not change your password. Check your connection and retry.",
      );
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={submit} className="mt-7 space-y-4">
      <label className="block">
        <span className="mb-1.5 block text-sm font-medium">New password</span>
        <input
          name="password"
          type="password"
          minLength={14}
          maxLength={256}
          autoComplete="new-password"
          required
          placeholder="At least 14 characters"
          className="h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]"
        />
      </label>
      <label className="block">
        <span className="mb-1.5 block text-sm font-medium">
          Confirm new password
        </span>
        <input
          name="confirmPassword"
          type="password"
          minLength={14}
          maxLength={256}
          autoComplete="new-password"
          required
          placeholder="Re-enter your new password"
          className="h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]"
        />
      </label>
      <Button className="w-full" size="lg" disabled={pending}>
        {pending ? "Updating password…" : "Change password"}
      </Button>
      {error ? (
        <p
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
        >
          {error}
        </p>
      ) : null}
      {message ? (
        <p
          role="status"
          className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-800"
        >
          {message}
        </p>
      ) : null}
    </form>
  );
}

export default function ResetPasswordPage() {
  return (
    <div className="w-full max-w-sm">
      <h1 className="text-2xl font-semibold">Choose a new password</h1>
      <p className="mt-2 text-sm text-slate-600">
        Compromised passwords are rejected and all other devices are signed out.
      </p>
      <Suspense
        fallback={<div className="mt-7 h-24 animate-pulse rounded bg-muted" />}
      >
        <ResetPasswordForm />
      </Suspense>
      <Link
        href="/sign-in"
        className="mt-6 block text-center text-sm text-[var(--harbour-700)] hover:underline"
      >
        Return to sign in
      </Link>
    </div>
  );
}
