"use client";

import { LogOut, ShieldCheck } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useState } from "react";
import { signOut } from "@/lib/auth/client";
import { cn } from "@/lib/utils";

export function ClientPortalShell({
  children,
  organisationName,
  userName,
}: {
  children: React.ReactNode;
  organisationName: string;
  userName: string;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const [signingOut, setSigningOut] = useState(false);
  const engagementsActive =
    pathname === "/portal" || pathname.startsWith("/portal/engagements/");
  const preferencesActive = pathname === "/account/preferences";
  const securityActive = pathname === "/portal/security";
  return (
    <div className="min-h-screen bg-background">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-[var(--harbour-700)] focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-white focus:shadow-lg"
      >
        Skip to main content
      </a>
      <header className="border-b bg-paper">
        <div className="mx-auto flex min-h-16 max-w-6xl flex-wrap items-center gap-4 px-4 py-3 sm:px-6">
          <Link href="/portal" className="flex items-center gap-3">
            <Image
              src="/brand/dingodocs-logo-mark.png"
              alt=""
              width={36}
              height={36}
              className="size-9 object-contain"
              priority
            />
            <span>
              <span className="block text-sm font-semibold">
                DingoDocs portal
              </span>
              <span className="block text-xs text-slate-500">
                {organisationName}
              </span>
            </span>
          </Link>
          <nav
            className="ml-auto flex items-center gap-1"
            aria-label="Client portal"
          >
            <Link
              href="/portal"
              aria-current={engagementsActive ? "page" : undefined}
              className={cn(
                "rounded-md px-3 py-2 text-sm font-medium",
                engagementsActive
                  ? "bg-primary-soft text-[var(--harbour-700)]"
                  : "text-slate-600 hover:bg-muted",
              )}
            >
              Engagements
            </Link>
            <Link
              href="/account/preferences"
              aria-current={preferencesActive ? "page" : undefined}
              className={cn(
                "rounded-md px-3 py-2 text-sm font-medium",
                preferencesActive
                  ? "bg-primary-soft text-[var(--harbour-700)]"
                  : "text-slate-600 hover:bg-muted",
              )}
            >
              Preferences
            </Link>
            <Link
              href="/portal/security"
              aria-current={securityActive ? "page" : undefined}
              className={cn(
                "rounded-md px-3 py-2 text-sm font-medium",
                securityActive
                  ? "bg-primary-soft text-[var(--harbour-700)]"
                  : "text-slate-600 hover:bg-muted",
              )}
            >
              Security
            </Link>
            <button
              type="button"
              aria-label={`Sign out ${userName}`}
              title="Sign out"
              disabled={signingOut}
              className="ml-1 rounded-md p-2 text-slate-500 hover:bg-muted hover:text-slate-900 disabled:opacity-50"
              onClick={async () => {
                setSigningOut(true);
                try {
                  await signOut();
                } finally {
                  router.push("/sign-in");
                  router.refresh();
                }
              }}
            >
              <LogOut className="size-4" aria-hidden="true" />
            </button>
          </nav>
        </div>
      </header>
      <main
        id="main-content"
        tabIndex={-1}
        className="mx-auto max-w-6xl px-4 py-8 outline-none sm:px-6"
      >
        {children}
      </main>
      <footer className="mx-auto flex max-w-6xl items-center gap-2 px-4 pb-8 text-xs text-slate-500 sm:px-6">
        <ShieldCheck className="size-4" /> Restricted to engagements explicitly
        shared with you.
      </footer>
    </div>
  );
}
