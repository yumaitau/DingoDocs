// Ports src/app/onboarding/page.tsx and src/app/invite/[token]/page.tsx.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router";
import { Button } from "@/components/ui/button";
import {
  action,
  api,
  ApiError,
  formObject,
  redirectOnAuthError,
} from "@/lib/api";
import { usePageTitle } from "@/lib/head";
import { isSafeInternalPath, safeInternalPath } from "@/lib/internal-path";
import { sessionQueryKey } from "@/lib/session";
import { signOut } from "./auth-client";

function errorMessage(error: unknown, fallback: string) {
  return error instanceof ApiError ? error.message : fallback;
}

export function OnboardingPage() {
  usePageTitle(null);
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  const state = useQuery({
    queryKey: ["authcore", "onboarding"],
    queryFn: () =>
      api<{ redirect: string | null; canCreateOrganisation?: boolean }>(
        "/api/app/authcore/onboarding",
      ),
    retry: false,
  });
  if (state.error instanceof ApiError && state.error.status === 401)
    return <Navigate to="/sign-in?next=%2Fonboarding" replace />;
  if (state.data?.redirect && isSafeInternalPath(state.data.redirect))
    return <Navigate to={state.data.redirect} replace />;

  const canCreateOrganisation = state.isSuccess
    ? (state.data.canCreateOrganisation ?? true)
    : false;

  async function leaveAccount() {
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    try {
      const result = await signOut();
      if (result.error) {
        setError("Could not sign you out. Try again.");
        inFlight.current = false;
        setPending(false);
        return;
      }
      await navigate("/sign-in");
      queryClient.setQueryData(sessionQueryKey, null);
      queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "app" });
    } catch {
      setError("Could not sign you out. Try again.");
      inFlight.current = false;
      setPending(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    try {
      const result = await action(
        "/api/app/authcore/create-organisation",
        formObject(event.currentTarget),
      );
      queryClient.removeQueries({ queryKey: sessionQueryKey });
      navigate(safeInternalPath(result.redirect, "/dashboard"));
    } catch (caught) {
      inFlight.current = false;
      setPending(false);
      if (redirectOnAuthError(caught)) return;
      setError(errorMessage(caught, "Could not create the organisation"));
    }
  }

  return (
    <main className="grid min-h-screen place-items-center bg-background px-5 py-10">
      <div className="w-full max-w-lg rounded-xl border bg-paper p-6 shadow-[0_16px_50px_rgba(28,45,65,0.08)] sm:p-8">
        <img
          src="/brand/dingodocs-logo-mark.png"
          alt="DingoDocs"
          width={40}
          height={40}
          className="size-10 object-contain"
        />
        {state.isPending ? (
          <>
            <p className="mt-7 text-sm font-medium text-[var(--harbour-700)]">
              Workspace access
            </p>
            <h1 className="mt-2 text-2xl font-semibold tracking-[-0.02em]">
              Checking your account…
            </h1>
            <p className="mt-2 max-w-[55ch] text-sm leading-6 text-slate-600">
              Loading your organisation memberships and server settings.
            </p>
          </>
        ) : state.isError ? (
          <>
            <p className="mt-7 text-sm font-medium text-[var(--harbour-700)]">
              Workspace access
            </p>
            <h1 className="mt-2 text-2xl font-semibold tracking-[-0.02em]">
              Could not load onboarding status
            </h1>
            <p
              role="alert"
              className="mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
            >
              {error ||
                errorMessage(
                  state.error,
                  "Could not verify your workspace access. Try again or sign out.",
                )}
            </p>
            <div className="mt-6 flex flex-col gap-3">
              <Button
                type="button"
                size="lg"
                className="w-full"
                disabled={pending}
                onClick={() => void state.refetch()}
              >
                Try again
              </Button>
              <Button
                type="button"
                variant="secondary"
                size="lg"
                className="w-full"
                disabled={pending}
                onClick={() => void leaveAccount()}
              >
                Sign out
              </Button>
            </div>
          </>
        ) : canCreateOrganisation ? (
          <>
            <p className="mt-7 text-sm font-medium text-[var(--harbour-700)]">
              Set up your workspace
            </p>
            <h1 className="mt-2 text-2xl font-semibold tracking-[-0.02em]">
              Create an organisation
            </h1>
            <p className="mt-2 max-w-[55ch] text-sm leading-6 text-slate-600">
              Joining a team that already uses DingoDocs? Don&apos;t create one
              here. Open the link in your invitation email, or ask them to send
              a new one.
            </p>
            <p className="mt-2 max-w-[55ch] text-sm leading-6 text-slate-600">
              Organisation boundaries isolate clients, engagements, evidence,
              reports, and team access.
            </p>
            <form onSubmit={submit} className="mt-7">
              <label>
                <span className="mb-1.5 block text-sm font-medium">
                  Organisation name
                </span>
                <input
                  name="name"
                  required
                  minLength={2}
                  maxLength={100}
                  autoFocus
                  className="h-11 w-full rounded-md border bg-paper px-3 text-sm shadow-sm outline-none focus:border-[var(--harbour-500)]"
                  placeholder="Example Security Consulting"
                />
              </label>
              {error ? (
                <p
                  role="alert"
                  className="mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
                >
                  {error}
                </p>
              ) : null}
              <Button size="lg" className="mt-5 w-full" disabled={pending}>
                Create organisation
              </Button>
            </form>
          </>
        ) : (
          <>
            <p className="mt-7 text-sm font-medium text-[var(--harbour-700)]">
              Organisation access required
            </p>
            <h1 className="mt-2 text-2xl font-semibold tracking-[-0.02em]">
              No active organisation membership
            </h1>
            <p className="mt-2 max-w-[55ch] text-sm leading-6 text-slate-600">
              Only a platform administrator can create a new organisation on
              this server. Open the link in your invitation email, or ask an
              administrator to add you.
            </p>
            {error ? (
              <p
                role="alert"
                className="mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
              >
                {error}
              </p>
            ) : null}
            <Button
              type="button"
              variant="secondary"
              size="lg"
              className="mt-6 w-full"
              disabled={pending}
              onClick={() => void leaveAccount()}
            >
              Sign out
            </Button>
          </>
        )}
      </div>
    </main>
  );
}

export function InvitationPage() {
  usePageTitle(null);
  const { token = "" } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const inFlight = useRef(false);
  const invitation = useQuery({
    queryKey: ["authcore", "invite", token],
    queryFn: () =>
      api<{
        email: string;
        organisationName?: string;
        role?: string;
        alreadyMember?: boolean;
      }>(`/api/app/authcore/invite/${encodeURIComponent(token)}`),
    retry: false,
  });
  const signInPath = `/sign-in?next=${encodeURIComponent(`/invite/${encodeURIComponent(token)}`)}`;
  if (invitation.error instanceof ApiError && invitation.error.status === 401)
    return <Navigate to={signInPath} replace />;

  const loadError = invitation.error
    ? errorMessage(
        invitation.error,
        "This invitation link is invalid or has expired.",
      )
    : "";

  async function accept(event: FormEvent) {
    event.preventDefault();
    if (inFlight.current || pending || !invitation.data) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    try {
      const result = await action(
        `/api/app/authcore/invite/${encodeURIComponent(token)}/accept`,
      );
      queryClient.removeQueries({ queryKey: sessionQueryKey });
      navigate(safeInternalPath(result.redirect, "/dashboard"));
    } catch (caught) {
      if (redirectOnAuthError(caught)) return;
      setError(errorMessage(caught, "Could not accept the invitation"));
      inFlight.current = false;
      setPending(false);
    }
  }

  // An invitation belongs to one email address, so somebody signed in with
  // another account needs a way out that leads back here.
  async function switchAccount() {
    if (inFlight.current || pending) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    const result = await signOut();
    if (result.error) {
      setError("Could not sign you out. Try again.");
      inFlight.current = false;
      setPending(false);
      return;
    }
    await navigate(signInPath);
    queryClient.setQueryData(sessionQueryKey, null);
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== "app" });
  }

  return (
    <main className="mx-auto grid min-h-screen max-w-lg place-items-center p-6">
      <section className="w-full rounded-xl border bg-paper p-8 text-center shadow-sm">
        <h1 className="text-2xl font-semibold">Organisation invitation</h1>
        {invitation.data?.alreadyMember ? (
          <p className="mt-3 text-sm text-slate-600">
            You are already a member of {invitation.data.organisationName}.{" "}
            <Link
              to="/dashboard"
              className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline"
            >
              Open DingoDocs
            </Link>
          </p>
        ) : invitation.error ? null : (
          <p className="mt-3 text-sm text-slate-600">
            {invitation.data?.organisationName
              ? `Join ${invitation.data.organisationName} as ${invitation.data.role?.replaceAll("_", " ")}. `
              : ""}
            Accept this invitation as {invitation.data?.email ?? ""}.
            Invitations expire after 72 hours and can only be used once.
          </p>
        )}
        <form onSubmit={accept} className="mt-6">
          {error || loadError ? (
            <p
              role="alert"
              className="mb-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800"
            >
              {error || loadError}
            </p>
          ) : null}
          {invitation.data?.alreadyMember ? null : (
            <Button size="lg" disabled={pending || !invitation.data}>
              Accept invitation
            </Button>
          )}
        </form>
        <p className="mt-6 text-sm text-slate-600">
          Not your account?{" "}
          <button
            type="button"
            disabled={pending}
            onClick={() => void switchAccount()}
            className="font-medium text-[var(--harbour-700)] underline-offset-4 hover:underline disabled:opacity-50"
          >
            Use a different account
          </button>
        </p>
      </section>
    </main>
  );
}
