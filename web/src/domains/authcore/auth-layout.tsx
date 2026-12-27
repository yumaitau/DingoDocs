// OWNED BY auth-core. Port of src/app/(auth)/layout.tsx: artwork panel +
// form column. The artwork is a copy of docs/assets/dingodocs-banner.png
// (the Next layout imported it the same way, so Vite bundles it).
import { QueryClientContext } from "@tanstack/react-query";
import { useContext, useEffect } from "react";
import { Link, Outlet } from "react-router";
import { markSigningOut } from "@/lib/session";
import dingoArtwork from "./assets/dingodocs-banner.png";

export function AuthLayout() {
  const queryClient = useContext(QueryClientContext);
  useEffect(() => {
    if (queryClient) markSigningOut(queryClient, false);
  }, [queryClient]);
  return (
    <main className="grid min-h-[100dvh] bg-paper lg:grid-cols-[minmax(0,1.1fr)_minmax(420px,0.9fr)]">
      <section className="relative isolate hidden overflow-hidden border-r bg-[var(--slate-950)] px-12 py-10 text-white lg:flex lg:flex-col">
        <img
          src={dingoArtwork}
          alt=""
          sizes="58vw"
          loading="eager"
          className="absolute inset-0 -z-20 h-full w-full object-cover opacity-55"
        />
        <div
          className="absolute inset-0 -z-10 bg-[linear-gradient(90deg,rgba(34,18,12,0.94)_0%,rgba(34,18,12,0.72)_58%,rgba(34,18,12,0.36)_100%)]"
          aria-hidden="true"
        />
        <Link
          to="/"
          className="flex items-center gap-2 text-sm font-semibold text-[#fff3e5]"
        >
          <img
            src="/brand/dingodocs-logo-mark.png"
            alt=""
            width={32}
            height={32}
            className="size-8 object-contain"
          />
          DingoDocs
        </Link>
        <div className="my-auto max-w-xl">
          <p className="mb-4 text-sm font-semibold text-[#f0aa74]">
            Security assessment operations
          </p>
          <h1 className="max-w-[13ch] text-5xl font-semibold leading-[1.02] tracking-[-0.045em] text-[#fff3e5]">
            Keep every engagement defensible, from scope to final delivery.
          </h1>
          <p className="mt-5 max-w-[52ch] text-base leading-7 text-[#dfc5b0]">
            Plan work, preserve evidence, review findings, publish reports, and
            track remediation in one self-hosted workspace.
          </p>
        </div>
        <p className="text-xs text-[#c7aa92]">
          Open source. Self-hosted. Telemetry off by default.
        </p>
      </section>
      <section className="flex min-h-[100dvh] items-center justify-center bg-[var(--paper)] px-5 py-10 sm:px-10">
        <div className="w-full max-w-sm">
          <Link
            to="/"
            className="mb-8 inline-flex items-center gap-2 text-sm font-semibold lg:hidden"
          >
            <img
              src="/brand/dingodocs-logo-mark.png"
              alt=""
              width={36}
              height={36}
              className="size-9 object-contain"
            />
            DingoDocs
          </Link>
          <Outlet />
        </div>
      </section>
    </main>
  );
}
