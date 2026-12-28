import { Fragment, type ReactNode } from "react";
import { cn } from "@/lib/utils";

// Read-only view of the Markdown that the finding editor writes. It follows
// the same rules as the report renderer (internal/app/reports/markdown.go):
// anything ambiguous, such as a glob, a shell prompt or snake_case, stays as
// typed. Everything becomes React text, so nothing in it can add markup.

type Item = { text: string; ordered: boolean; number: number; nested: Item[] };
type Block =
  | { kind: "text" | "heading" | "quote" | "code"; text: string }
  | { kind: "list"; items: Item[] }
  | { kind: "table"; rows: string[][] };

const itemPattern = /^( *)(?:[-*]|(\d{1,9})\.) +(\S.*)$/;
const delimiterPattern = /^ *\|? *:?-+:? *(\| *:?-+:? *)*\|? *$/;
const blank = (line: string | undefined) => !line?.trim();

/** Splits a table row on its pipes, leaving `a|b` in code alone. */
function cells(line: string) {
  const parts = [""];
  let code = false;
  for (const char of line.trim().replaceAll("\\|", "\u0000")) {
    if (char === "`") code = !code;
    if (char === "|" && !code) parts.push("");
    else parts[parts.length - 1] += char;
  }
  if (!parts[0].trim()) parts.shift();
  if (!parts.at(-1)?.trim()) parts.pop();
  return parts.map((part) => part.trim().replaceAll("\u0000", "|"));
}

function parse(source: string): Block[] {
  const lines = source.replace(/\r\n?/g, "\n").replaceAll("\t", "    ");
  const all = lines.split("\n");
  const blocks: Block[] = [];
  for (let i = 0; i < all.length;) {
    const line = all[i];
    if (blank(line)) {
      i++;
      continue;
    }
    if (line.startsWith("```")) {
      let end = i + 1;
      while (end < all.length && !all[end].startsWith("```")) end++;
      blocks.push({ kind: "code", text: all.slice(i + 1, end).join("\n") });
      i = end + 1;
      continue;
    }
    if (
      line.includes("|") &&
      all[i + 1]?.includes("|") &&
      delimiterPattern.test(all[i + 1]) &&
      cells(line).length === cells(all[i + 1]).length
    ) {
      const rows = [cells(line)];
      for (i += 2; i < all.length && all[i].includes("|"); i++)
        rows.push(cells(all[i]));
      blocks.push({ kind: "table", rows });
      continue;
    }
    if (blank(all[i - 1]) && blank(all[i + 1])) {
      const heading = /^#{1,3} +(\S.*)$/.exec(line);
      const quote = /^> +(\S.*)$/.exec(line);
      if (heading || quote) {
        blocks.push({
          kind: heading ? "heading" : "quote",
          text: (heading ?? quote)![1],
        });
        i++;
        continue;
      }
    }
    if (/^ {0,3}(?:[-*]|\d{1,9}\.) +\S/.test(line)) {
      const items: Item[] = [];
      const base = itemPattern.exec(line)![1].length;
      while (i < all.length) {
        const match = itemPattern.exec(all[i]);
        if (match) {
          const item: Item = {
            text: match[3],
            ordered: match[2] !== undefined,
            number: Number(match[2] ?? 0),
            nested: [],
          };
          const deeper = match[1].length >= base + 2 && items.length;
          (deeper ? items.at(-1)!.nested : items).push(item);
        } else if (!blank(all[i]) && all[i].startsWith("  ")) {
          const last = items.at(-1)!;
          (last.nested.at(-1) ?? last).text += `\n${all[i].trim()}`;
        } else if (!(blank(all[i]) && itemPattern.test(all[i + 1] ?? "")))
          break;
        i++;
      }
      blocks.push({ kind: "list", items });
      continue;
    }
    const start = i;
    do i++;
    while (
      i < all.length &&
      !blank(all[i]) &&
      !all[i].startsWith("```") &&
      !/^(?:[-*]|1\.) +\S/.test(all[i])
    );
    blocks.push({ kind: "text", text: all.slice(start, i).join("\n") });
  }
  return blocks;
}

const inlinePattern = new RegExp(
  [
    /`(?<code>[^`\n]+)`/,
    /(?<!!)\[(?<label>[^\]\n]{1,500})\]\((?<url>(?:https?:\/\/|mailto:)[^\s()<>]+)\)/,
    /(?<![\w*])\*\*(?<bold>[^\s*](?:[^\n]{0,2000}?[^\s*])?)\*\*(?![\w*])/,
    /(?<![\w*/\\.])\*(?<italic>[\p{L}\p{N}"“‘(](?:[^*\n]*[^\s*])?)\*(?![\w*/\\]|\.\w)/u,
  ]
    .map((pattern) => pattern.source)
    .join("|"),
  "gu",
);

function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let from = 0;
  for (const match of text.matchAll(inlinePattern)) {
    const { code, label, url, bold, italic } = match.groups!;
    out.push(text.slice(from, match.index));
    from = match.index + match[0].length;
    const key = match.index;
    if (code) out.push(<code key={key}>{code}</code>);
    else if (url)
      out.push(
        <a
          key={key}
          href={url}
          target="_blank"
          rel="noopener noreferrer nofollow"
          className="font-medium text-[var(--harbour-700)] underline underline-offset-2"
        >
          {label}
        </a>,
      );
    else if (bold) out.push(<strong key={key}>{inline(bold)}</strong>);
    else out.push(<em key={key}>{inline(italic)}</em>);
  }
  out.push(text.slice(from));
  return out;
}

function List({ items }: { items: Item[] }) {
  // A change of marker starts another list, as it does in the reports.
  const groups: Item[][] = [];
  for (const item of items) {
    const group = groups.at(-1);
    if (group?.[0].ordered === item.ordered) group.push(item);
    else groups.push([item]);
  }
  return groups.map((group, index) => {
    const Tag = group[0].ordered ? "ol" : "ul";
    return (
      <Tag
        key={index}
        className={cn("pl-5", group[0].ordered ? "list-decimal" : "list-disc")}
        {...(group[0].ordered ? { start: group[0].number } : {})}
      >
        {group.map((item, i) => (
          <li key={i}>
            {inline(item.text)}
            {item.nested.length ? <List items={item.nested} /> : null}
          </li>
        ))}
      </Tag>
    );
  });
}

export function Markdown({
  children,
  className,
}: {
  children: string;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "space-y-2 text-sm leading-6 wrap-anywhere [&_code]:font-mono [&_code]:text-[0.9em]",
        className,
      )}
    >
      {parse(children).map((block, index) => (
        <Fragment key={index}>
          {block.kind === "list" ? (
            <List items={block.items} />
          ) : block.kind === "table" ? (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr>
                    {block.rows[0].map((cell, i) => (
                      <th key={i} className="border bg-muted px-2 py-1">
                        {inline(cell)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {block.rows.slice(1).map((row, r) => (
                    <tr key={r}>
                      {row.map((cell, i) => (
                        <td key={i} className="border px-2 py-1 align-top">
                          {inline(cell)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : block.kind === "code" ? (
            <pre className="overflow-x-auto rounded-md bg-muted p-3 text-xs leading-5">
              <code>{block.text}</code>
            </pre>
          ) : (
            <p
              className={cn(
                "whitespace-pre-wrap",
                block.kind === "heading" && "font-semibold",
                block.kind === "quote" && "border-l-2 pl-3 italic",
              )}
            >
              {inline(block.text)}
            </p>
          )}
        </Fragment>
      ))}
    </div>
  );
}
