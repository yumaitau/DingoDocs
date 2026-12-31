import { SlidersHorizontal, X } from "lucide-react";
import { Fragment, useId, useRef, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import { Button } from "./button";

type Criterion = { name: string; label: string; value: string };

/** Keep every field in the GET form, even when the extra controls are closed.
 * Chips reflect applied parameters, independently of unsubmitted edits. */
export function FilterRow({
  fieldKey,
  children,
  extra,
  criteria,
  actions,
}: {
  fieldKey: string;
  children: ReactNode;
  extra: ReactNode;
  criteria: Criterion[];
  actions: ReactNode;
}) {
  const [params] = useSearchParams();
  const [expanded, setExpanded] = useState(false);
  const id = useId();
  const toggle = useRef<HTMLButtonElement>(null);
  const active = criteria.filter(({ value }) => value);
  return (
    <>
      <div className="filter-row">
        {/* Reset uncontrolled fields without replacing the disclosure or its focus. */}
        <Fragment key={fieldKey}>{children}</Fragment>
        <div className="col-span-full flex flex-wrap items-center gap-2 md:col-auto">
          <Button
            ref={toggle}
            type="button"
            variant="secondary"
            aria-label={
              active.length ? `Filter, ${active.length} applied` : "Filter"
            }
            aria-controls={id}
            aria-expanded={expanded}
            onClick={() => setExpanded(!expanded)}
          >
            <SlidersHorizontal aria-hidden className="size-4" />
            Filter
            {active.length > 0 && (
              <span className="rounded bg-muted px-1.5 text-xs tabular-nums">
                {active.length}
              </span>
            )}
          </Button>
          {actions}
        </div>
      </div>
      <div key={fieldKey} id={id} hidden={!expanded}>
        <div className="mt-4 grid gap-4 md:grid-flow-col md:auto-cols-fr">
          {extra}
        </div>
      </div>
      {active.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-2">
          {active.map(({ name, label, value }) => {
            const next = new URLSearchParams(params);
            next.delete(name);
            next.delete("page");
            return (
              <Link
                key={name}
                to={{ search: next.toString() }}
                onClick={(event) => {
                  if (
                    event.button === 0 &&
                    !event.metaKey &&
                    !event.ctrlKey &&
                    !event.altKey &&
                    !event.shiftKey
                  )
                    toggle.current?.focus();
                }}
                aria-label={`Remove ${label} filter, ${value}`}
                className="inline-flex min-h-8 max-w-full items-center gap-2 rounded-md bg-muted px-3 text-xs font-medium hover:bg-primary-soft"
              >
                <span className="wrap-anywhere">
                  {label}: {value}
                </span>
                <X aria-hidden className="size-3.5" />
              </Link>
            );
          })}
        </div>
      )}
    </>
  );
}
