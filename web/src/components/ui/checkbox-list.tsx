import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { cn } from "@/lib/utils";

/** Lists longer than this get a search box and scroll instead of growing. */
const searchableFrom = 13;

const byLabel = new Intl.Collator("en-AU", { numeric: true });

export type CheckboxOption = {
  value: string;
  label: string;
  detail?: string;
  checked?: boolean;
};

/**
 * A group of checkboxes submitted under one field name. Options the search
 * hides stay in the form, so a ticked option is always submitted.
 */
export function CheckboxList({
  label,
  name,
  options,
  listClassName,
  itemClassName,
}: {
  label: string;
  name: string;
  options: CheckboxOption[];
  listClassName?: string;
  itemClassName?: string;
}) {
  const list = useRef<HTMLDivElement>(null);
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState(
    () => options.filter((option) => option.checked).length,
  );
  const boxes = () =>
    Array.from(list.current?.querySelectorAll<HTMLInputElement>("input") ?? []);
  const count = () => setSelected(boxes().filter((box) => box.checked).length);

  // A form resets after it saves, which changes the boxes without an event.
  useEffect(() => {
    const form = list.current?.closest("form");
    const onReset = () =>
      setTimeout(() => {
        setSearch("");
        count();
      });
    form?.addEventListener("reset", onReset);
    return () => form?.removeEventListener("reset", onReset);
  }, []);

  const searchable = options.length >= searchableFrom;
  const needle = search.trim().toLowerCase();
  const matches = (option: CheckboxOption) =>
    `${option.label} ${option.detail ?? ""}`.toLowerCase().includes(needle);
  const sorted = [...options].sort((a, b) => byLabel.compare(a.label, b.label));
  const shown = options.filter(matches).length;

  return (
    <>
      {searchable ? (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <input
            type="search"
            aria-label={`Search ${label.toLowerCase()}`}
            placeholder="Search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            onKeyDown={(event: KeyboardEvent) => {
              // Enter in a search box must not submit the surrounding form.
              if (event.key === "Enter") event.preventDefault();
            }}
            className="h-9 min-w-40 flex-1 rounded-md border bg-paper px-3 text-sm sm:max-w-xs"
          />
          {needle && shown ? (
            <button
              type="button"
              className="min-h-9 px-2 text-xs font-medium text-[var(--harbour-700)] hover:underline"
              onClick={() => {
                for (const box of boxes())
                  if (!box.closest("label")?.hidden) box.checked = true;
                count();
              }}
            >
              Select {shown} shown
            </button>
          ) : null}
          <p role="status" className="text-xs text-slate-600">
            {selected} of {options.length} selected
          </p>
        </div>
      ) : null}
      <div
        ref={list}
        onChange={count}
        className={cn(
          "mt-2",
          listClassName,
          searchable && "max-h-56 overflow-y-auto rounded-md border p-3",
        )}
      >
        {sorted.map((option) => (
          <label
            key={option.value}
            hidden={searchable && !matches(option)}
            className={cn(
              "flex gap-2 text-sm [&[hidden]]:hidden",
              option.detail ? "items-start" : "items-center",
              itemClassName,
            )}
          >
            <input
              type="checkbox"
              name={name}
              value={option.value}
              defaultChecked={option.checked}
            />
            {option.detail ? (
              <span className="min-w-0 wrap-anywhere">
                {option.label}
                <span className="block text-xs text-slate-500">
                  {option.detail}
                </span>
              </span>
            ) : (
              option.label
            )}
          </label>
        ))}
        {searchable && !shown ? (
          <p className="text-sm text-slate-500">Nothing matches.</p>
        ) : null}
      </div>
    </>
  );
}
