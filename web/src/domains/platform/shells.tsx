// OWNED BY platform. Placeholder shells; platform ports
// src/components/app-shell.tsx and client-portal-shell.tsx here, keeping the
// exported names and props (the router in web/src/app/router.tsx imports
// them). Accessible names used by tests (nav links, "Sign out", the
// organisation name) must match the Next shells exactly.
import type { ReactNode } from "react";
import { Link } from "react-router";

export type ShellProps = {
  organisationName: string;
  userName: string;
  children: ReactNode;
};

export function AppShell({ organisationName, userName, children }: ShellProps) {
  return (
    <div className="min-h-[100dvh] bg-background">
      <header className="flex items-center justify-between border-b bg-paper px-4 py-3">
        <Link to="/dashboard" className="font-semibold">
          DingoDocs
        </Link>
        <span className="text-sm text-slate-600">
          {organisationName} · {userName}
        </span>
      </header>
      <main id="main">{children}</main>
    </div>
  );
}

export function ClientPortalShell({
  organisationName,
  userName,
  children,
}: ShellProps) {
  return (
    <div className="min-h-[100dvh] bg-background">
      <header className="flex items-center justify-between border-b bg-paper px-4 py-3">
        <Link to="/portal" className="font-semibold">
          DingoDocs
        </Link>
        <span className="text-sm text-slate-600">
          {organisationName} · {userName}
        </span>
      </header>
      <main id="main">{children}</main>
    </div>
  );
}
