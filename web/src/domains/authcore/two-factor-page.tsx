// Port of src/app/(auth)/sign-in/two-factor/page.tsx + two-factor-form.tsx.
import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button";
import { usePageTitle } from "@/lib/head";
import { safeInternalPath } from "@/lib/internal-path";
import { sessionQueryKey } from "@/lib/session";
import { authClient } from "./auth-client";
import { normaliseOtpCode } from "./two-factor";

type Mode = "totp" | "backup";

const input =
  "h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]";

export default function TwoFactorPage() {
  usePageTitle("Two-factor verification");
  return (
    <div className="w-full max-w-sm">
      <h2 className="text-2xl font-semibold tracking-[-0.02em]">
        Two-factor verification
      </h2>
      <p className="mt-2 text-sm text-slate-600">
        Enter the 6-digit code from your authenticator app, or one of your
        recovery codes.
      </p>
      <TwoFactorForm />
      <p className="mt-6 text-center text-sm text-slate-500">
        <Link
          to="/sign-in"
          className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline"
        >
          Back to sign in
        </Link>
      </p>
    </div>
  );
}

function TwoFactorForm() {
  const [search] = useSearchParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const next = safeInternalPath(search.get("next"));
  const [mode, setMode] = useState<Mode>("totp");
  const [code, setCode] = useState("");
  const [trustDevice, setTrustDevice] = useState(false);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    const body = {
      code: mode === "totp" ? normaliseOtpCode(code) : code.trim(),
      trustDevice,
    };
    try {
      const result =
        mode === "totp"
          ? await authClient.twoFactor.verifyTotp(body)
          : await authClient.twoFactor.verifyBackupCode(body);
      if (result.error) {
        inFlight.current = false;
        setPending(false);
        setError(
          result.error.code === "INVALID_TWO_FACTOR_COOKIE"
            ? "Your sign-in attempt expired. Go back and sign in again."
            : (result.error.message ?? "That code was not accepted"),
        );
        return;
      }
      queryClient.removeQueries({ queryKey: sessionQueryKey });
      navigate(next, { replace: true });
    } catch {
      inFlight.current = false;
      setPending(false);
      setError("Could not verify the code. Check your connection and retry.");
    }
  }

  function switchMode(nextMode: Mode) {
    setMode(nextMode);
    setCode("");
    setError("");
  }

  return (
    <form onSubmit={submit} className="mt-7 space-y-4">
      {mode === "totp" ? (
        <label className="block">
          <span className="mb-1.5 block text-sm font-medium">
            Authenticator code
          </span>
          <input
            required
            autoFocus
            autoComplete="one-time-code"
            inputMode="numeric"
            pattern="[0-9 \-]{6,8}"
            maxLength={8}
            value={code}
            onChange={(event) => setCode(event.target.value)}
            className={`${input} font-mono tracking-[0.3em]`}
          />
        </label>
      ) : (
        <label className="block">
          <span className="mb-1.5 block text-sm font-medium">
            Recovery code
          </span>
          <input
            required
            autoFocus
            autoComplete="off"
            spellCheck={false}
            value={code}
            onChange={(event) => setCode(event.target.value)}
            className={`${input} font-mono`}
          />
        </label>
      )}
      <label className="flex items-center gap-2 text-sm text-slate-600">
        <input
          type="checkbox"
          checked={trustDevice}
          onChange={(event) => setTrustDevice(event.target.checked)}
        />
        Trust this device for 30 days
      </label>
      {error ? (
        <p
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
        >
          {error}
        </p>
      ) : null}
      <Button className="w-full" size="lg" disabled={pending}>
        {pending ? "Verifying…" : "Verify"}
      </Button>
      <button
        type="button"
        disabled={pending}
        className="w-full text-center text-sm font-medium text-[var(--harbour-700)] hover:underline disabled:opacity-50"
        onClick={() => switchMode(mode === "totp" ? "backup" : "totp")}
      >
        {mode === "totp"
          ? "Use a recovery code instead"
          : "Use an authenticator code instead"}
      </button>
    </form>
  );
}
