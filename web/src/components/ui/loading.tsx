import { LoaderCircle } from "lucide-react";

/**
 * Page and section loading state. The visible text must stay exactly
 * "Loading": lib/load-hold.ts looks for it. `loading-delayed` hides the
 * message for the first moments so quick loads do not flash.
 */
export function Loading() {
  return (
    <div
      role="status"
      aria-live="polite"
      className="loading-delayed flex items-center gap-2 px-4 py-6 text-sm text-slate-600 sm:px-6 lg:px-8"
    >
      <LoaderCircle aria-hidden="true" className="size-4 animate-spin" />
      Loading
    </div>
  );
}
