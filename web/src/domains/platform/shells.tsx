// OWNED BY platform. Ports src/components/app-shell.tsx (navigation, mobile
// drawer, notification bell, command palette, locale switch) and
// src/components/client-portal-shell.tsx, keeping export names, props,
// visible text and accessible names identical (tests select by role/name).
import * as Dialog from "@radix-ui/react-dialog";
import { useQueryClient } from "@tanstack/react-query";
import { Command } from "cmdk";
import {
  Activity,
  ArrowLeftRight,
  Bell,
  BookOpen,
  BriefcaseBusiness,
  Building2,
  Cable,
  CalendarDays,
  ChartNoAxesCombined,
  CheckSquare,
  ChevronRight,
  ClipboardList,
  Clock3,
  FileText,
  FolderKanban,
  Gauge,
  History,
  Languages,
  Library,
  LogOut,
  Menu,
  Search,
  Settings,
  ShieldCheck,
  Users,
  X,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import {
  api,
  ApiError,
  browserNavigation,
  redirectOnAuthError,
  type ApiErrorBody,
} from "@/lib/api";
import { safeInternalPath } from "@/lib/internal-path";
import { revealInScroller } from "@/lib/scroll";
import { signOut as authSignOut } from "@/domains/authcore/auth-client";
import {
  markSigningOut,
  sessionQueryKey,
  useLoadedSession,
  useOptionalSessionRole,
  type AppSession,
} from "@/lib/session";
import {
  announceSignOut,
  forgetSignOut,
  rememberSignOut,
} from "@/lib/session-activity";
import { cn } from "@/lib/utils";
import { getDictionary } from "./i18n";
import { LocaleSwitch, useStoredLocale } from "./locale-switch";

export type ShellProps = {
  organisationName: string;
  userName: string;
  children: ReactNode;
};

type NavKey = keyof ReturnType<typeof getDictionary>["nav"];
type NavItem = { labelKey: NavKey; href: string; icon: LucideIcon };

export const primaryNav: NavItem[] = [
  { labelKey: "dashboard", href: "/dashboard", icon: Gauge },
  { labelKey: "analytics", href: "/analytics", icon: ChartNoAxesCombined },
  { labelKey: "clients", href: "/clients", icon: Building2 },
  { labelKey: "engagements", href: "/engagements", icon: ShieldCheck },
  { labelKey: "schedule", href: "/schedule", icon: CalendarDays },
  { labelKey: "programs", href: "/programs", icon: FolderKanban },
  {
    labelKey: "opportunities",
    href: "/opportunities",
    icon: BriefcaseBusiness,
  },
  { labelKey: "findingsLibrary", href: "/findings-library", icon: Library },
  { labelKey: "reports", href: "/reports", icon: FileText },
  { labelKey: "tasks", href: "/tasks", icon: CheckSquare },
  { labelKey: "runbooks", href: "/runbooks", icon: ClipboardList },
  { labelKey: "templates", href: "/templates", icon: BookOpen },
  { labelKey: "importsExports", href: "/imports", icon: ArrowLeftRight },
];
export const secondaryNav: NavItem[] = [
  { labelKey: "preferences", href: "/account/preferences", icon: Clock3 },
  { labelKey: "team", href: "/team", icon: Users },
  { labelKey: "auditLog", href: "/audit", icon: History },
  { labelKey: "integrations", href: "/integrations", icon: Cable },
  { labelKey: "settings", href: "/settings", icon: Settings },
];

const ADMIN_ONLY_NAV_KEYS = new Set<NavKey>([
  "auditLog",
  "integrations",
  "settings",
]);
const ADMIN_NAV_ROLES = new Set([
  "platform_administrator",
  "organisation_owner",
  "organisation_administrator",
]);
const ENGAGEMENT_CREATOR_ROLES = new Set([
  "platform_administrator",
  "organisation_owner",
  "organisation_administrator",
  "engagement_manager",
]);

function visibleSecondaryNav(role: string | undefined): NavItem[] {
  if (!role || ADMIN_NAV_ROLES.has(role)) return secondaryNav;
  return secondaryNav.filter((item) => !ADMIN_ONLY_NAV_KEYS.has(item.labelKey));
}

function canCreateEngagement(role: string | undefined): boolean {
  return !role || ENGAGEMENT_CREATOR_ROLES.has(role);
}

function formatNotificationTime(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  try {
    return new Intl.DateTimeFormat("en-AU", {
      day: "numeric",
      month: "short",
      hour: "numeric",
      minute: "2-digit",
    }).format(date);
  } catch {
    return "";
  }
}

/** Active when the path is the destination or one of its sub-paths. */
export function isActivePath(pathname: string, href: string) {
  return pathname === href || pathname.startsWith(`${href}/`);
}

/** Better Auth signOut() then push("/sign-in") + refresh(). */
function useSignOut() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const [signingOut, setSigningOut] = useState(false);
  const inFlight = useRef(false);
  async function signOut() {
    if (inFlight.current || signingOut) return;
    inFlight.current = true;
    setSigningOut(true);
    markSigningOut(client, true);
    // A page still loading would be refused once the session ends, and its
    // error would redirect to /sign-in?next=<current path>.
    await client.cancelQueries();
    const sessionId = client.getQueryData<AppSession | null>(sessionQueryKey)
      ?.session?.id;
    announceSignOut();
    rememberSignOut(sessionId);
    try {
      // auth-core's signOut() follows an identity-provider logout URL
      // (RP-initiated logout for Entra/OIDC accounts) like better-auth's
      // redirectPlugin did.
      const result = await authSignOut();
      if (!result?.error) forgetSignOut();
    } catch {
      /* signOut() swallowed failures too; navigation still happens */
    } finally {
      // Leave the guarded route first and clear the session without firing an
      // active /api/app/session refetch (which would 401 while the guard is
      // still unmounting during React's deferred transition to /sign-in).
      await navigate("/sign-in");
      client.setQueryData(sessionQueryKey, null);
      client.removeQueries({ predicate: (q) => q.queryKey[0] !== "app" });
      void client.invalidateQueries({
        queryKey: sessionQueryKey,
        refetchType: "none",
      });
      inFlight.current = false;
      setSigningOut(false);
    }
  }
  return { signingOut, signOut };
}

export function AppShell({ children, organisationName, userName }: ShellProps) {
  const { pathname } = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const appShellRef = useRef<HTMLDivElement>(null);
  // Radix returns focus to a Dialog.Trigger only. The drawer and the palette
  // are opened by plain buttons and a shortcut, so the opener is kept here.
  const openerRef = useRef<HTMLElement | null>(null);
  const drawerToPaletteRef = useRef(false);

  function returnFocus(event: Event) {
    event.preventDefault();
    openerRef.current?.focus();
  }

  function openPalette(opener: HTMLElement) {
    openerRef.current = opener;
    setPaletteOpen(true);
  }

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        const focused = document.activeElement;
        // Already inside a dialog: keep the opener of that dialog.
        if (
          focused instanceof HTMLElement &&
          !focused.closest('[role="dialog"]')
        )
          openerRef.current = focused === document.body ? null : focused;
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    const appShell = appShellRef.current;
    appShell?.setAttribute("data-command-palette-ready", "true");
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      appShell?.setAttribute("data-command-palette-ready", "false");
    };
  }, []);

  return (
    <div
      ref={appShellRef}
      className="min-h-screen bg-background lg:grid lg:grid-cols-[232px_minmax(0,1fr)]"
      data-command-palette-ready="false"
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-[var(--harbour-700)] focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-white focus:shadow-lg"
      >
        Skip to main content
      </a>
      <aside className="navigation-rail sticky top-0 hidden h-dvh border-r lg:block">
        <Navigation
          pathname={pathname}
          organisationName={organisationName}
          userName={userName}
          onNavigate={() => setMobileOpen(false)}
          onSearch={openPalette}
        />
      </aside>

      <div className="min-w-0">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b bg-paper px-4 lg:hidden">
          <button
            type="button"
            aria-label="Open navigation"
            className="-ml-2 grid size-11 place-items-center rounded-md hover:bg-muted"
            onClick={(event) => {
              openerRef.current = event.currentTarget;
              setMobileOpen(true);
            }}
          >
            <Menu className="size-5" />
          </button>
          <div className="flex items-center gap-2">
            <img
              src="/brand/dingodocs-logo-mark.png"
              alt=""
              width={28}
              height={28}
              className="size-7 object-contain"
            />
            <span className="text-sm font-semibold">DingoDocs</span>
          </div>
          <div className="-mr-2 flex items-center">
            <NotificationBell align="right" />
            <button
              type="button"
              aria-label="Open command palette"
              className="grid size-11 place-items-center rounded-md hover:bg-muted"
              onClick={(event) => openPalette(event.currentTarget)}
            >
              <Search className="size-5" />
            </button>
          </div>
        </header>
        <main id="main-content" tabIndex={-1} className="min-w-0 outline-none">
          {children}
        </main>
      </div>

      <Dialog.Root open={mobileOpen} onOpenChange={setMobileOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-slate-950/30" />
          <Dialog.Content
            aria-describedby={undefined}
            onCloseAutoFocus={(event) => {
              if (drawerToPaletteRef.current) {
                // The palette takes focus and returns it when it closes.
                drawerToPaletteRef.current = false;
                event.preventDefault();
              } else returnFocus(event);
            }}
            className="fixed inset-y-0 left-0 z-50 navigation-rail w-[min(88vw,300px)] border-r shadow-xl"
          >
            <Dialog.Title className="sr-only">Navigation</Dialog.Title>
            <Dialog.Close
              aria-label="Close navigation"
              className="absolute right-3 top-2.5 z-10 grid size-11 place-items-center rounded-md hover:bg-muted"
            >
              <X className="size-4" />
            </Dialog.Close>
            <Navigation
              pathname={pathname}
              organisationName={organisationName}
              userName={userName}
              hideBell
              drawerHeaderPadding
              onNavigate={() => setMobileOpen(false)}
              onSearch={() => {
                drawerToPaletteRef.current = true;
                setMobileOpen(false);
                setPaletteOpen(true);
              }}
            />
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      <CommandPalette
        open={paletteOpen}
        onOpenChange={setPaletteOpen}
        onCloseAutoFocus={returnFocus}
      />
    </div>
  );
}

function Navigation({
  pathname,
  organisationName,
  userName,
  onNavigate,
  onSearch,
  hideBell = false,
  drawerHeaderPadding = false,
}: {
  pathname: string;
  organisationName: string;
  userName: string;
  onNavigate: () => void;
  onSearch: (opener: HTMLElement) => void;
  hideBell?: boolean;
  drawerHeaderPadding?: boolean;
}) {
  const locale = useStoredLocale();
  const dictionary = getDictionary(locale);
  const role = useOptionalSessionRole();
  const adminNav = useMemo(() => visibleSecondaryNav(role), [role]);
  const { signingOut, signOut } = useSignOut();
  const listsRef = useRef<HTMLDivElement>(null);

  // On short viewports the lists scroll; keep the current page in view.
  useEffect(() => {
    const lists = listsRef.current;
    const current = lists?.querySelector<HTMLElement>('[aria-current="page"]');
    if (lists && current) revealInScroller(lists, current);
  }, [pathname]);

  return (
    <div className="flex h-full flex-col px-3 py-3">
      <div
        className={cn(
          "flex h-10 items-center gap-2 px-2",
          drawerHeaderPadding && "pr-10",
        )}
      >
        <img
          src="/brand/dingodocs-logo-mark.png"
          alt=""
          width={28}
          height={28}
          className="size-7 object-contain"
        />
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold leading-tight">DingoDocs</div>
          <div className="truncate text-[11px] text-slate-500">
            {organisationName}
          </div>
        </div>
        {hideBell ? null : <NotificationBell align="left" />}
      </div>
      <button
        type="button"
        onClick={(event) => onSearch(event.currentTarget)}
        className="state-transition mt-4 flex h-10 w-full items-center gap-2 rounded-md bg-muted px-3 text-left text-sm text-slate-600 hover:border-slate-300 hover:text-slate-700"
      >
        <Search className="size-4" aria-hidden="true" />
        <span className="flex-1">Search or jump to</span>
        <kbd className="rounded border bg-paper px-1.5 py-0.5 font-sans text-[10px]">
          ⌘K
        </kbd>
      </button>
      {/* Scroll the nav lists so the account/sign-out row stays reachable
          on short viewports instead of overflowing the sticky sidebar. */}
      <div
        ref={listsRef}
        className="scrollbar-subtle mt-4 min-h-0 flex-1 overflow-y-auto"
      >
        <nav aria-label="Primary" className="space-y-0.5">
          {primaryNav.map((item) => (
            <NavLink
              key={item.href}
              item={{
                href: item.href,
                icon: item.icon,
                label: dictionary.nav[item.labelKey],
              }}
              active={isActivePath(pathname, item.href)}
              onClick={onNavigate}
            />
          ))}
        </nav>
        <div className="my-2 border-t" />
        <nav aria-label="Administration" className="space-y-0.5">
          {adminNav.map((item) => (
            <NavLink
              key={item.href}
              item={{
                href: item.href,
                icon: item.icon,
                label: dictionary.nav[item.labelKey],
              }}
              active={isActivePath(pathname, item.href)}
              onClick={onNavigate}
            />
          ))}
        </nav>
      </div>
      <div className="mt-2 flex items-center gap-2.5 border-t px-2.5 pt-2 text-slate-600">
        <Languages aria-hidden="true" className="size-4" />
        <LocaleSwitch value={locale} className="min-w-0 flex-1" />
      </div>
      <div className="mt-1 flex items-center gap-1">
        <Link
          to="/account/security"
          onClick={onNavigate}
          title="Account security"
          className="flex min-w-0 flex-1 items-center gap-2 rounded-md px-2 py-2 text-left hover:bg-muted"
        >
          <span className="grid size-7 place-items-center rounded-full bg-[var(--harbour-100)] text-xs font-semibold text-[var(--harbour-700)]">
            {Array.from(userName.trim()).slice(0, 2).join("").toUpperCase() ||
              "?"}
          </span>
          <span className="min-w-0 flex-1 truncate text-sm font-medium">
            {userName}
          </span>
          <ChevronRight className="size-4 text-slate-400" />
        </Link>
        <button
          type="button"
          aria-label={`Sign out ${userName}`}
          title="Sign out"
          disabled={signingOut}
          className="grid size-9 place-items-center rounded-md text-slate-500 hover:bg-muted hover:text-slate-900 disabled:opacity-50"
          onClick={() => void signOut()}
        >
          <LogOut className="size-4" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

type InboxItem = {
  id: string;
  title: string;
  eventType: string;
  actionUrl: string | null;
  readAt: string | null;
  createdAt: string;
};
type InboxPayload = { notifications?: InboxItem[]; unreadCount?: number };

function NotificationBell({ align = "right" }: { align?: "left" | "right" }) {
  const navigate = useNavigate();
  const mfaBlocked = useLoadedSession()?.mfa?.blocked === true;
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const hasLoadedRef = useRef(false);
  const markInFlightRef = useRef(false);
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<InboxItem[]>([]);
  const [unread, setUnread] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [marking, setMarking] = useState(false);

  function applyPayload(body: InboxPayload) {
    setItems(body.notifications ?? []);
    setUnread(body.unreadCount ?? 0);
  }

  useEffect(() => {
    // Until the person has set up MFA the server refuses this, and every
    // refusal is recorded. Opening the list still asks.
    if ((hasLoadedRef.current || mfaBlocked) && !open) return;
    hasLoadedRef.current = true;
    let cancelled = false;
    api<InboxPayload>("/api/notifications")
      .then((body) => {
        if (!cancelled && body) {
          applyPayload(body);
          setError(null);
        }
      })
      .catch((caught) => {
        if (!cancelled && open) {
          if (redirectOnAuthError(caught)) return;
          setError(
            caught instanceof ApiError
              ? caught.message
              : "Could not load notifications.",
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, mfaBlocked]);

  useEffect(() => {
    if (!open) return;
    const onPointer = (event: PointerEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      // The focused item is about to unmount: hand focus back to the bell.
      if (rootRef.current?.contains(document.activeElement))
        buttonRef.current?.focus();
      setOpen(false);
    };
    window.addEventListener("pointerdown", onPointer);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("pointerdown", onPointer);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  async function mark(body: { id?: string; all?: true }) {
    if (body.all && (unread === 0 || markInFlightRef.current)) return;
    if (body.all) {
      markInFlightRef.current = true;
      setMarking(true);
    }
    try {
      applyPayload(
        await api<InboxPayload>("/api/notifications", {
          method: "POST",
          body,
        }),
      );
      setError(null);
    } catch (caught) {
      if (redirectOnAuthError(caught)) return;
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Could not update notifications.",
      );
    } finally {
      if (body.all) {
        markInFlightRef.current = false;
        setMarking(false);
      }
    }
  }

  return (
    <div ref={rootRef} className="relative">
      <button
        ref={buttonRef}
        type="button"
        aria-expanded={open}
        aria-label={
          unread > 0 ? `Notifications, ${unread} unread` : "Notifications"
        }
        className={cn(
          "relative grid place-items-center rounded-md text-slate-600 hover:bg-muted hover:text-slate-950",
          align === "left" ? "size-9" : "size-11",
        )}
        onClick={() => setOpen((current) => !current)}
      >
        <Bell
          className={align === "left" ? "size-4" : "size-5"}
          aria-hidden="true"
        />
        {unread > 0 ? (
          <span className="absolute right-0.5 top-0.5 grid min-w-4 place-items-center rounded-full bg-[var(--harbour-700)] px-1 text-[10px] font-semibold leading-4 text-white">
            {unread > 9 ? "9+" : unread}
          </span>
        ) : null}
      </button>
      {open ? (
        <div
          className={cn(
            "absolute top-full z-50 mt-1 w-72 overflow-hidden rounded-lg border bg-paper shadow-[0_16px_40px_rgba(28,45,65,0.16)]",
            align === "left" ? "left-0" : "right-0",
          )}
        >
          <div className="flex items-center justify-between border-b px-3 py-2">
            <span className="text-sm font-semibold">Notifications</span>
            <button
              type="button"
              disabled={marking}
              aria-disabled={unread === 0 || marking || undefined}
              className={cn(
                "text-xs font-medium text-[var(--harbour-700)] hover:underline disabled:opacity-50",
                unread === 0 && "text-slate-400 hover:no-underline",
              )}
              onClick={() => void mark({ all: true })}
            >
              Mark all read
            </button>
          </div>
          {error ? (
            <p
              role="alert"
              className="border-b bg-red-50 px-3 py-2 text-xs text-red-700"
            >
              {error}
            </p>
          ) : null}
          <ul className="scrollbar-subtle max-h-80 overflow-y-auto">
            {items.length === 0 ? (
              <li className="px-3 py-6 text-center text-sm text-slate-500">
                No notifications
              </li>
            ) : (
              items.map((item) => {
                const timeLabel = formatNotificationTime(item.createdAt);
                return (
                  <li key={item.id} className="border-b last:border-b-0">
                    <button
                      type="button"
                      className={cn(
                        "flex w-full items-start gap-2 px-3 py-2 text-left text-sm text-slate-700 hover:bg-[var(--harbour-50)]",
                        item.readAt ? "font-normal" : "font-medium",
                      )}
                      onClick={() => {
                        if (!item.readAt) void mark({ id: item.id });
                        buttonRef.current?.focus();
                        setOpen(false);
                        const safe = safeInternalPath(item.actionUrl, "");
                        if (safe) navigate(safe);
                      }}
                    >
                      <span
                        aria-hidden="true"
                        className={cn(
                          "mt-1.5 size-2 shrink-0 rounded-full",
                          item.readAt
                            ? "bg-transparent"
                            : "bg-[var(--harbour-600)]",
                        )}
                      />
                      <span className="min-w-0 flex-1">
                        <span className="line-clamp-2 block">{item.title}</span>
                        {timeLabel ? (
                          <span
                            aria-hidden="true"
                            className="mt-0.5 block text-[11px] font-normal text-slate-500"
                          >
                            {timeLabel}
                          </span>
                        ) : null}
                      </span>
                    </button>
                  </li>
                );
              })
            )}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

function NavLink({
  item,
  active,
  onClick,
}: {
  item: { label: string; href: string; icon: LucideIcon };
  active: boolean;
  onClick: () => void;
}) {
  const Icon = item.icon;
  return (
    <Link
      to={item.href}
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      className={cn(
        "state-transition flex min-h-8 items-center gap-3 rounded-md px-3 py-1.5 text-sm font-medium",
        active
          ? "bg-[var(--harbour-100)] text-[var(--harbour-700)]"
          : "text-slate-600 hover:bg-muted hover:text-slate-950",
      )}
    >
      <Icon aria-hidden="true" className="size-[18px]" />
      {item.label}
    </Link>
  );
}

type SearchHit = {
  type: string;
  id: string;
  title: string;
  subtitle: string;
  href: string;
};

function CommandPalette({
  open,
  onOpenChange,
  onCloseAutoFocus,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCloseAutoFocus: (event: Event) => void;
}) {
  const navigate = useNavigate();
  const locale = useStoredLocale();
  const role = useOptionalSessionRole();
  const items = useMemo(
    () =>
      [...primaryNav, ...visibleSecondaryNav(role)].map((item) => ({
        href: item.href,
        icon: item.icon,
        label: getDictionary(locale).nav[item.labelKey],
      })),
    [locale, role],
  );
  const [results, setResults] = useState<SearchHit[]>([]);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const searchAbortRef = useRef<AbortController | null>(null);
  const searchTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      searchAbortRef.current?.abort();
      if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
    },
    [],
  );

  function go(href: string) {
    // Search results can point at API previews (evidence, portal reports).
    const safe = safeInternalPath(href, "");
    if (!safe) return;
    if (safe.startsWith("/api/")) browserNavigation.assign(safe);
    else navigate(safe);
  }

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen) {
      searchAbortRef.current?.abort();
      searchAbortRef.current = null;
      if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
      searchTimerRef.current = null;
      setResults([]);
      setSearching(false);
      setSearchError(null);
    }
    onOpenChange(nextOpen);
  }

  function search(query: string) {
    searchAbortRef.current?.abort();
    searchAbortRef.current = null;
    if (searchTimerRef.current) clearTimeout(searchTimerRef.current);
    searchTimerRef.current = null;
    setSearchError(null);
    const bounded = query.slice(0, 200);
    if (bounded.trim().length < 2) {
      setSearching(false);
      return setResults([]);
    }
    setSearching(true);
    searchTimerRef.current = setTimeout(() => {
      const controller = new AbortController();
      searchAbortRef.current = controller;
      fetch(`/api/search?q=${encodeURIComponent(bounded)}`, {
        signal: controller.signal,
        credentials: "same-origin",
      })
        .then(async (response) => {
          if (response.ok) {
            return (await response.json()) as { results?: SearchHit[] };
          }
          let payload: ApiErrorBody | null = null;
          try {
            payload = (await response.json()) as ApiErrorBody;
          } catch {
            // Fall back to generic search error message.
          }
          const hasMessage = Boolean(
            payload?.error?.message || payload?.message,
          );
          throw new ApiError(
            response.status,
            hasMessage
              ? payload
              : {
                  error: {
                    code: payload?.error?.code ?? payload?.code,
                    message: "Search is temporarily unavailable. Try again.",
                  },
                },
          );
        })
        .then((value) => {
          if (!controller.signal.aborted) {
            setResults(value.results ?? []);
            setSearchError(null);
            setSearching(false);
          }
        })
        .catch((caught: unknown) => {
          if (!controller.signal.aborted) {
            if (redirectOnAuthError(caught)) return;
            setResults([]);
            setSearchError(
              caught instanceof Error && caught.message
                ? caught.message
                : "Search is temporarily unavailable. Try again.",
            );
            setSearching(false);
          }
        });
    }, 180);
  }

  return (
    <Dialog.Root open={open} onOpenChange={handleOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-slate-950/35" />
        <Dialog.Content
          aria-describedby={undefined}
          onCloseAutoFocus={onCloseAutoFocus}
          className="fixed left-1/2 top-[12vh] z-50 w-[calc(100%-2rem)] max-w-xl -translate-x-1/2 overflow-hidden rounded-xl border bg-paper shadow-[0_24px_80px_rgba(28,45,65,0.22)]"
        >
          <Dialog.Title className="sr-only">Command palette</Dialog.Title>
          <Command label="Global command palette" className="w-full">
            <div className="flex items-center gap-2 border-b px-4">
              <Search aria-hidden="true" className="size-4 text-slate-400" />
              <Command.Input
                autoFocus
                maxLength={200}
                placeholder="Search pages, clients, engagements, or actions"
                onValueChange={search}
                className="h-13 min-w-0 flex-1 bg-transparent px-2 text-sm outline-none placeholder:text-slate-500 focus-visible:outline-offset-[-3px]"
              />
              <kbd className="rounded border bg-muted px-1.5 py-0.5 text-[10px] text-slate-600">
                esc
              </kbd>
            </div>
            <Command.List className="scrollbar-subtle max-h-[min(420px,60vh)] overflow-y-auto p-2">
              {searchError ? (
                <p
                  role="alert"
                  className="mx-2 my-1 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700"
                >
                  {searchError}
                </p>
              ) : null}
              {searching ? (
                <div className="px-3 py-4 text-center text-xs text-slate-500">
                  Searching…
                </div>
              ) : results.length || searchError ? null : (
                <Command.Empty className="px-3 py-10 text-center text-sm text-slate-500">
                  No matching commands
                </Command.Empty>
              )}
              {/* Server results are already full-text ranked; forceMount stops
                  cmdk re-filtering them by title/subtitle and hiding body hits. */}
              <Command.Group
                forceMount={results.length > 0}
                heading="Search results"
                className="text-xs text-slate-500 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-2"
              >
                {results.map((result) => (
                  <Command.Item
                    key={`${result.type}-${result.id}`}
                    value={`search:${result.type}:${result.id}`}
                    forceMount
                    onSelect={() => {
                      go(result.href);
                      handleOpenChange(false);
                    }}
                    className="flex cursor-default items-center justify-between gap-3 rounded-md px-2 py-2.5 text-sm text-slate-700 data-[selected=true]:bg-[var(--harbour-50)]"
                  >
                    <span className="min-w-0">
                      <span className="block truncate font-medium">
                        {result.title}
                      </span>
                      <span className="block truncate text-xs text-slate-500">
                        {result.subtitle}
                      </span>
                    </span>
                    <span className="text-[10px] uppercase text-slate-500">
                      {result.type}
                    </span>
                  </Command.Item>
                ))}
              </Command.Group>
              <Command.Group
                heading="Navigate"
                className="text-xs text-slate-500 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-2"
              >
                {items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <Command.Item
                      key={item.href}
                      value={item.label}
                      onSelect={() => {
                        const safe = safeInternalPath(item.href, "");
                        if (safe) navigate(safe);
                        handleOpenChange(false);
                      }}
                      className="flex cursor-default items-center gap-2.5 rounded-md px-2 py-2.5 text-sm text-slate-700 data-[selected=true]:bg-[var(--harbour-50)] data-[selected=true]:text-[var(--harbour-700)]"
                    >
                      <Icon className="size-4" />
                      {item.label}
                    </Command.Item>
                  );
                })}
              </Command.Group>
              {canCreateEngagement(role) ? (
                <>
                  <Command.Separator className="my-1 border-t" />
                  <Command.Group
                    heading="Quick actions"
                    className="text-xs text-slate-500 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-2"
                  >
                    <Command.Item
                      onSelect={() => {
                        navigate("/engagements/new");
                        handleOpenChange(false);
                      }}
                      className="flex cursor-default items-center gap-2.5 rounded-md px-2 py-2.5 text-sm text-slate-700 data-[selected=true]:bg-[var(--harbour-50)]"
                    >
                      <Activity className="size-4" />
                      Create engagement
                    </Command.Item>
                  </Command.Group>
                </>
              ) : null}
            </Command.List>
          </Command>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function ClientPortalShell({
  children,
  organisationName,
  userName,
}: ShellProps) {
  const { pathname } = useLocation();
  const { signingOut, signOut } = useSignOut();
  const engagementsActive =
    pathname === "/portal" || pathname.startsWith("/portal/engagements/");
  const preferencesActive = pathname === "/account/preferences";
  const securityActive =
    pathname === "/portal/security" || pathname === "/account/security";
  const linkClass = (active: boolean) =>
    cn(
      "rounded-md px-3 py-2 text-sm font-medium",
      active
        ? "bg-primary-soft text-[var(--harbour-700)]"
        : "text-slate-600 hover:bg-muted",
    );
  return (
    <div className="min-h-screen bg-background">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:bg-[var(--harbour-700)] focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:text-white focus:shadow-lg"
      >
        Skip to main content
      </a>
      <header className="border-b bg-paper">
        <div className="mx-auto flex min-h-16 max-w-6xl flex-wrap items-center gap-3 px-4 py-3 sm:px-6">
          <Link to="/portal" className="flex items-center gap-3">
            <img
              src="/brand/dingodocs-logo-mark.png"
              alt=""
              width={36}
              height={36}
              className="size-9 object-contain"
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
          <div className="ml-auto sm:order-last sm:-ml-3">
            <NotificationBell align="right" />
          </div>
          <nav
            className="-mx-3 flex w-[calc(100%+1.5rem)] flex-wrap items-center justify-between gap-1 sm:mx-0 sm:ml-auto sm:w-auto sm:justify-start"
            aria-label="Client portal"
          >
            <Link
              to="/portal"
              aria-current={engagementsActive ? "page" : undefined}
              className={linkClass(engagementsActive)}
            >
              Engagements
            </Link>
            <Link
              to="/account/preferences"
              aria-current={preferencesActive ? "page" : undefined}
              className={linkClass(preferencesActive)}
            >
              Preferences
            </Link>
            <Link
              to="/portal/security"
              aria-current={securityActive ? "page" : undefined}
              className={linkClass(securityActive)}
            >
              Security
            </Link>
            <button
              type="button"
              aria-label={`Sign out ${userName}`}
              title="Sign out"
              disabled={signingOut}
              className="ml-1 grid size-9 place-items-center rounded-md text-slate-500 hover:bg-muted hover:text-slate-900 disabled:opacity-50"
              onClick={() => void signOut()}
            >
              <LogOut className="size-4" aria-hidden="true" />
            </button>
          </nav>
        </div>
      </header>
      <main
        id="main-content"
        tabIndex={-1}
        className="mx-auto max-w-6xl px-4 py-6 outline-none sm:px-6"
      >
        {children}
      </main>
      <footer className="mx-auto flex max-w-6xl items-center gap-2 px-4 pb-8 text-xs text-slate-600 sm:px-6">
        <ShieldCheck className="size-4" /> Restricted to engagements explicitly
        shared with you.
      </footer>
    </div>
  );
}
