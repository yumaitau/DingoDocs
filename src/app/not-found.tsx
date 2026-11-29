import Link from "next/link";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <main className="grid min-h-[100dvh] place-items-center bg-background px-5">
      <div className="w-full max-w-lg rounded-xl border bg-paper p-6 text-center">
        <p className="font-mono text-xs font-semibold uppercase tracking-[0.12em] text-[var(--harbour-700)]">
          404 · Not found
        </p>
        <h1 className="mt-2 text-lg font-semibold tracking-[-0.01em]">
          Page not found
        </h1>
        <p className="mt-2 text-sm text-slate-600">
          The page or record you requested does not exist or is not accessible
          in your active organisation.
        </p>
        <div className="mt-5 flex justify-center gap-2">
          <Button asChild>
            <Link href="/dashboard">Go to dashboard</Link>
          </Button>
          <Button asChild variant="secondary">
            <Link href="/">Home</Link>
          </Button>
        </div>
      </div>
    </main>
  );
}
