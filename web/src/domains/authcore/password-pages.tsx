// Ports src/app/(auth)/forgot-password/page.tsx and reset-password/page.tsx.
import { useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { usePageTitle } from "@/lib/head";
import { authClient } from "./auth-client";

const field =
  "h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]";

export function ForgotPasswordPage() {
  usePageTitle(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || pending) return;
    inFlight.current = true;
    const formData = new FormData(event.currentTarget);
    setPending(true);
    setError("");
    setMessage("");
    try {
      const result = await authClient.requestPasswordReset({
        email: String(formData.get("email")),
        redirectTo: "/reset-password",
      });
      if (result.error) {
        setError(
          result.error.message ??
            "Could not send the reset link. Check your connection and try again.",
        );
        return;
      }
      setMessage(
        "If that account exists, a short-lived reset link has been sent.",
      );
    } catch {
      setError(
        "Could not send the reset link. Check your connection and try again.",
      );
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  }

  return (
    <div className="w-full max-w-sm">
      <h1 className="text-2xl font-semibold">Reset your password</h1>
      <p className="mt-2 text-sm text-slate-600">
        Reset links expire after 30 minutes and revoke other sessions when used.
      </p>
      <form onSubmit={submit} className="mt-7 space-y-4">
        <label className="block">
          <span className="mb-1.5 block text-sm font-medium">Email</span>
          <input
            name="email"
            type="email"
            autoComplete="email"
            required
            placeholder="you@example.com"
            className={field}
          />
        </label>
        <Button className="w-full" size="lg" disabled={pending}>
          {pending ? "Sending…" : "Send reset link"}
        </Button>
      </form>
      {error ? (
        <p
          role="alert"
          className="mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
        >
          {error}
        </p>
      ) : null}
      {message ? (
        <p
          role="status"
          className="mt-4 rounded-md border border-blue-200 bg-blue-50 px-3 py-2 text-sm text-blue-800"
        >
          {message}
        </p>
      ) : null}
      <Link
        to="/sign-in"
        className="mt-6 block text-center text-sm text-[var(--harbour-700)] hover:underline"
      >
        Return to sign in
      </Link>
    </div>
  );
}

function ResetPasswordForm() {
  const [search] = useSearchParams();
  const [message, setMessage] = useState("");
  const [error, setError] = useState(() =>
    search.get("error") === "INVALID_TOKEN"
      ? "This reset link has expired or already been used. Request a new one."
      : "",
  );
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || pending) return;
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
    inFlight.current = true;
    setPending(true);
    try {
      const result = await authClient.resetPassword({ token, newPassword });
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
      inFlight.current = false;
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
          className={field}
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
          className={field}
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

export function ResetPasswordPage() {
  usePageTitle(null);
  return (
    <div className="w-full max-w-sm">
      <h1 className="text-2xl font-semibold">Choose a new password</h1>
      <p className="mt-2 text-sm text-slate-600">
        Compromised passwords are rejected and all other devices are signed out.
      </p>
      <ResetPasswordForm />
      <Link
        to="/sign-in"
        className="mt-6 block text-center text-sm text-[var(--harbour-700)] hover:underline"
      >
        Return to sign in
      </Link>
    </div>
  );
}
