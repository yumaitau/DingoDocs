// Port of src/components/markdown-field.tsx (findings-owned).

import Image from "@tiptap/extension-image";
import Link from "@tiptap/extension-link";
import { EditorContent, useEditor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import { useEffect, useId, useRef, useState } from "react";

function escapeHtml(value: string) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

const LIST_ITEM = /^(\s*)(?:([-*])|(\d{1,9})\.)\s+(.*)$/;
const IMAGE_LINE = /^!\[([^\]]*)\]\((https?:\/\/[^)\s]+)\)$/;
const QUOTE_LINE = /^>(?: |$)/;

type ListItem = {
  indent: number;
  start: number | null;
  lines: string[];
};

const widthOf = (space: string) => space.replaceAll("\t", "    ").length;
const inlineLines = (lines: string[]) => lines.map(inlineMarkdown).join("<br>");

/** Index of the line that closes the fence opened at `open`, or -1. */
function fenceEnd(lines: string[], open: number) {
  const fence = lines[open].match(/^(`{3,})[\w+#.-]*\s*$/);
  if (!fence) return -1;
  return lines.findIndex(
    (line, index) =>
      index > open &&
      /^`+\s*$/.test(line) &&
      line.trim().length >= fence[1].length,
  );
}

/** Reads the list starting at `from`; returns its items and the next line. */
function readList(lines: string[], from: number): [ListItem[], number] {
  const items: ListItem[] = [];
  let index = from;
  let inFence = false;
  let hang = 0;
  while (index < lines.length) {
    const line = lines[index];
    const item = inFence ? null : line.match(LIST_ITEM);
    if (item) {
      hang = line.length - item[4].length;
      items.push({
        indent: widthOf(item[1]),
        start: item[3] ? Number(item[3]) : null,
        lines: [item[4]],
      });
    } else if (inFence || (line.trim() && /^\s{2}/.test(line))) {
      // A continuation line. Keep any indentation beyond the item's own.
      const extra = Math.min(line.length - line.trimStart().length, hang);
      items[items.length - 1].lines.push(line.slice(extra));
      if (line.trim().startsWith("```")) inFence = !inFence;
    } else if (!line.trim()) {
      let next = index;
      while (next < lines.length && !lines[next].trim()) next++;
      const after = lines[next]?.match(LIST_ITEM);
      if (!after) break;
      index = next;
      continue;
    } else break;
    index++;
  }
  return [items, index];
}

function listHtml(items: ListItem[]) {
  let at = 0;
  const level = (indent: number): string => {
    let html = "";
    while (at < items.length && items[at].indent >= indent) {
      const { start } = items[at];
      const ordered = start !== null;
      html += ordered
        ? `<ol${start === 1 ? "" : ` start="${start}"`}>`
        : "<ul>";
      while (
        at < items.length &&
        items[at].indent >= indent &&
        (items[at].start !== null) === ordered
      ) {
        const item = items[at++];
        const nested =
          at < items.length && items[at].indent >= item.indent + 2
            ? level(item.indent + 2)
            : "";
        html += `<li><p>${inlineLines(item.lines)}</p>${nested}</li>`;
      }
      html += ordered ? "</ol>" : "</ul>";
    }
    return html;
  };
  return level(0);
}

/**
 * Markdown to the visual editor's HTML. htmlToMarkdown reverses it: text this
 * does not format, such as a table, stays as typed, line breaks included.
 */
export function markdownToHtml(markdown: string): string {
  const lines = markdown.replaceAll("\r\n", "\n").split("\n");
  const html: string[] = [];
  const blank = (index: number) => !lines[index]?.trim();
  const startsBlock = (index: number) =>
    fenceEnd(lines, index) > 0 ||
    IMAGE_LINE.test(lines[index]) ||
    /^(?:[-*]|\d{1,9}\.)\s+/.test(lines[index]);

  let index = 0;
  while (index < lines.length) {
    const line = lines[index];
    if (blank(index)) {
      index++;
      continue;
    }
    const close = fenceEnd(lines, index);
    if (close > 0) {
      const language = line.replace(/^`+/, "").trim();
      html.push(
        `<pre><code${language ? ` class="language-${escapeHtml(language)}"` : ""}>${escapeHtml(lines.slice(index + 1, close).join("\n"))}</code></pre>`,
      );
      index = close + 1;
      continue;
    }
    if (startsBlock(index)) {
      const image = line.match(IMAGE_LINE);
      if (!image) {
        const [items, next] = readList(lines, index);
        html.push(listHtml(items));
        index = next;
        continue;
      }
      const src = safeImageUrl(image[2]);
      if (src) {
        html.push(
          `<img alt="${escapeHtml(image[1])}" src="${escapeHtml(src)}" />`,
        );
        index++;
        continue;
      }
    }
    // As in reports, a heading or quote needs a blank line on each side.
    const heading = line.match(/^(#{1,3})\s+(.*)$/);
    const alone = index === 0 || blank(index - 1);
    if (heading && alone && blank(index + 1)) {
      const level = heading[1].length;
      html.push(`<h${level}>${inlineMarkdown(heading[2])}</h${level}>`);
      index++;
      continue;
    }
    let end = index + 1;
    if (alone && QUOTE_LINE.test(line)) {
      while (end < lines.length && QUOTE_LINE.test(lines[end])) end++;
      if (blank(end)) {
        const quoted = lines.slice(index, end).map((l) => l.slice(2));
        html.push(
          `<blockquote>${markdownToHtml(quoted.join("\n"))}</blockquote>`,
        );
        index = end;
        continue;
      }
    }
    end = index + 1;
    while (end < lines.length && !blank(end) && !startsBlock(end)) end++;
    html.push(`<p>${inlineLines(lines.slice(index, end))}</p>`);
    index = end;
  }
  return html.join("") || "<p></p>";
}

function safeImageUrl(value: string) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    return url.href;
  } catch {
    return null;
  }
}

function safeLinkUrl(value: string) {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (
    trimmed.startsWith("/") &&
    !trimmed.startsWith("//") &&
    !/[\0-\x1f\x7f\s\\]/.test(trimmed)
  ) {
    return trimmed;
  }
  return linkHref(trimmed);
}

/** Safe link address, without the slash URL parsing adds to a bare domain. */
function linkHref(value: string) {
  const safe = safeImageUrl(value);
  return safe === `${value}/` ? value : safe;
}

function formatTextInline(value: string) {
  return escapeHtml(value)
    .replace(/\*\*\*([^*]+)\*\*\*/g, "<strong><em>$1</em></strong>")
    .replace(/\*\*((?:[^*]|\*(?!\*))+)\*\*/g, "<strong>$1</strong>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>");
}

function formatPlainInline(value: string) {
  const codePattern = /`([^`]+)`/g;
  let out = "";
  let lastIndex = 0;
  for (const match of value.matchAll(codePattern)) {
    const start = match.index ?? 0;
    out += formatTextInline(value.slice(lastIndex, start));
    out += `<code>${escapeHtml(match[1])}</code>`;
    lastIndex = start + match[0].length;
  }
  out += formatTextInline(value.slice(lastIndex));
  return out;
}

function inlineMarkdown(value: string) {
  const tokenPattern = /`([^`]+)`|\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g;
  let out = "";
  let lastIndex = 0;
  for (const match of value.matchAll(tokenPattern)) {
    const start = match.index ?? 0;
    out += formatPlainInline(value.slice(lastIndex, start));
    if (match[1] !== undefined) {
      out += `<code>${escapeHtml(match[1])}</code>`;
    } else {
      const safe = linkHref(match[3]);
      if (safe) {
        out += `<a href="${escapeHtml(safe)}" rel="noopener noreferrer nofollow">${formatPlainInline(match[2])}</a>`;
      } else {
        out += formatPlainInline(match[0]);
      }
    }
    lastIndex = start + match[0].length;
  }
  out += formatPlainInline(value.slice(lastIndex));
  return out;
}

export function htmlToMarkdown(html: string) {
  // Parse into an inert document so inline event handlers or external
  // resources inside HTML strings never execute or trigger network fetches.
  const root = new DOMParser().parseFromString(html, "text/html").body;
  const walkInline = (node: Node): string => {
    if (node.nodeType === Node.TEXT_NODE) return node.textContent ?? "";
    if (!(node instanceof HTMLElement)) return "";
    const inner = Array.from(node.childNodes).map(walkInline).join("");
    switch (node.tagName.toLowerCase()) {
      case "strong":
      case "b":
        return `**${inner}**`;
      case "em":
      case "i":
        return `*${inner}*`;
      case "code":
        return node.parentElement?.tagName.toLowerCase() === "pre"
          ? inner
          : `\`${inner}\``;
      case "a": {
        const href = safeLinkUrl(node.getAttribute("href") ?? "");
        return href ? `[${inner}](${href})` : inner;
      }
      case "br":
        return "\n";
      default:
        return inner;
    }
  };

  const indent = (text: string, by: string) =>
    text.replace(/\n(?=[^\n])/g, `\n${by}`);

  const listItem = (item: Element, marker: string) => {
    let text = "";
    for (const block of blocksOf(item))
      text += (text ? (block.list ? "\n" : "\n\n") : "") + block.text;
    return `${marker} ${indent(text, " ".repeat(marker.length + 1))}`;
  };

  const blocksOf = (parent: Element) => {
    const blocks: Array<{ text: string; list?: boolean }> = [];
    const push = (text: string, list = false) => {
      if (text.trim()) blocks.push({ text, list });
    };
    for (const child of Array.from(parent.childNodes)) {
      if (!(child instanceof HTMLElement)) {
        push(child.textContent?.trim() ?? "");
        continue;
      }
      const tag = child.tagName.toLowerCase();
      if (tag === "p") {
        push(walkInline(child));
      } else if (/^h[1-3]$/.test(tag)) {
        push(`${"#".repeat(Number(tag[1]))} ${walkInline(child)}`);
      } else if (tag === "ul" || tag === "ol") {
        const start = Number(child.getAttribute("start") ?? 1);
        push(
          Array.from(child.children)
            .map((item, index) =>
              listItem(item, tag === "ul" ? "-" : `${start + index}.`),
            )
            .join("\n"),
          true,
        );
      } else if (tag === "pre") {
        const code = walkInline(child);
        const language =
          child.querySelector("code")?.className.match(/language-(\S+)/)?.[1] ??
          "";
        const longest = Math.max(
          2,
          ...(code.match(/`+/g) ?? []).map((run) => run.length),
        );
        const fence = "`".repeat(longest + 1);
        push(`${fence}${language}\n${code}\n${fence}`);
      } else if (tag === "blockquote") {
        const quoted = blocksOf(child).map((block) => block.text);
        push(
          quoted
            .join("\n\n")
            .split("\n")
            .map((line) => (line ? `> ${line}` : ">"))
            .join("\n"),
        );
      } else if (tag === "hr") {
        push("---");
      } else if (tag === "img") {
        const src = safeImageUrl(child.getAttribute("src") ?? "");
        if (src) {
          const alt = (child.getAttribute("alt") ?? "")
            .replace(/[\r\n]+/g, " ")
            .replaceAll("]", "");
          push(`![${alt}](${src})`);
        }
      } else {
        push(walkInline(child).trim());
      }
    }
    return blocks;
  };

  return blocksOf(root)
    .map((block) => block.text)
    .join("\n\n")
    .replace(/^\n+|\s+$/g, "");
}

/**
 * Whether two Markdown texts differ only in ways that do not change what they
 * say: spacing around lists, code and images, bullet characters, and lists
 * numbered 1, 1, 1.
 */
export function sameMarkdown(a: string, b: string) {
  return comparable(a) === comparable(b);
}

function comparable(markdown: string) {
  const out: string[] = [];
  let inFence = false;
  let previous = 0;
  let afterItem = false;
  let gap = false;
  let tight = true;
  for (const raw of markdown.replaceAll("\r\n", "\n").split("\n")) {
    const line = raw.trimEnd();
    const fence = line.trim().startsWith("```");
    if (inFence && !fence) {
      out.push(raw);
      continue;
    }
    if (!line) {
      gap = true;
      afterItem = false;
      continue;
    }
    const item = fence ? null : line.match(LIST_ITEM);
    const block = fence || item !== null || IMAGE_LINE.test(line);
    if (gap && !tight && !block) out.push("");
    gap = false;
    if (item) {
      let marker = "-";
      if (item[3]) {
        const number = Number(item[3]);
        const follows =
          previous > 0 && (number === previous + 1 || number === 1);
        marker = follows ? "#." : `${number}.`;
        previous = follows ? previous + 1 : number;
      }
      out.push(`${marker} ${item[4].trimEnd()}`);
      afterItem = true;
    } else {
      if (!afterItem) previous = 0;
      out.push(afterItem ? line.trimStart() : line);
    }
    if (fence) inFence = !inFence;
    tight = block;
  }
  return out.join("\n");
}

export function markdownEditorExtensions() {
  return [
    // StarterKit v3 bundles Link; disable it so the configured Link below is
    // the only registration.
    StarterKit.configure({ link: false }),
    // Without Image, Tiptap drops <img> nodes and the next edit strips
    // screenshots from the saved markdown. markdownToHtml only emits http(s)
    // URLs as top-level images, so keep block images and reject data: URIs.
    Image.configure({ inline: false, allowBase64: false }),
    Link.configure({
      openOnClick: false,
      HTMLAttributes: { rel: "noopener noreferrer nofollow" },
    }),
  ];
}

// Without this the editor collapses runs of spaces, which misaligns tables.
const parseOptions = { preserveWhitespace: "full" } as const;

const editorClass =
  "max-w-none min-h-36 rounded-md border border-control bg-paper px-3 py-3 text-sm leading-6 focus-visible:outline-primary [&>*+*]:mt-2 [&_ul]:list-disc [&_ul]:pl-5 [&_ol]:list-decimal [&_ol]:pl-5 [&_li]:mt-1 [&_h1]:text-lg [&_h1]:font-semibold [&_h2]:text-base [&_h2]:font-semibold [&_h3]:font-semibold [&_a]:underline [&_blockquote]:border-l-2 [&_blockquote]:pl-3 [&_code]:font-mono [&_code]:text-xs [&_pre]:overflow-x-auto [&_pre]:rounded [&_pre]:bg-muted [&_pre]:p-3";

export function MarkdownField({
  name,
  label,
  defaultValue,
  className,
  onEdit,
  disabled = false,
}: {
  name: string;
  label?: string;
  defaultValue?: string | null;
  className?: string;
  onEdit?: () => void;
  disabled?: boolean;
}) {
  const id = useId();
  const saved = defaultValue ?? "";
  const [markdown, setMarkdown] = useState(saved);
  // The visual editor would lose part of this text, so edit its source.
  const [sourceOnly, setSourceOnly] = useState(false);
  const loaded = useRef<string | null>(null);
  const editor = useEditor({
    immediatelyRender: false,
    editable: !disabled,
    extensions: markdownEditorExtensions(),
    content: markdownToHtml(saved),
    parseOptions,
    editorProps: {
      attributes: {
        class: className ?? editorClass,
        "aria-label": label ?? name,
        id,
      },
    },
    onUpdate: ({ editor: current }) => {
      const next = htmlToMarkdown(current.getHTML());
      // Keep the author's own spacing until the text really changes.
      setMarkdown(sameMarkdown(next, saved) ? saved : next);
      // Paste and image commands can bypass the form's native input event.
      onEdit?.();
    },
  });

  useEffect(() => {
    if (!editor || loaded.current === saved) return;
    if (loaded.current !== null) {
      editor.commands.setContent(markdownToHtml(saved), {
        emitUpdate: false,
        parseOptions,
      });
      setMarkdown(saved);
    }
    loaded.current = saved;
    setSourceOnly(!sameMarkdown(htmlToMarkdown(editor.getHTML()), saved));
  }, [saved, editor]);

  useEffect(() => {
    if (!editor || editor.isEditable === !disabled) return;
    editor.setEditable(!disabled, false);
  }, [editor, disabled]);

  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5">
      {label ? (
        <label htmlFor={id} className="text-sm font-medium">
          {label}
        </label>
      ) : null}
      {sourceOnly ? (
        <>
          <textarea
            id={id}
            name={name}
            aria-describedby={`${id}-note`}
            disabled={disabled}
            rows={12}
            value={markdown}
            onChange={(event) => setMarkdown(event.target.value)}
            className="col-span-full w-full rounded-md border bg-paper px-3 py-2 font-mono text-xs disabled:opacity-60"
          />
          <p id={`${id}-note`} className="col-span-full text-xs text-slate-500">
            This text uses formatting the visual editor cannot keep, so you are
            editing its Markdown.
          </p>
        </>
      ) : (
        <>
          {!disabled ? (
            <div className="col-start-2 flex justify-end">
              <button
                className="min-h-8 text-xs font-medium text-slate-500 hover:text-slate-800"
                type="button"
                onClick={() => {
                  if (!editor) return;
                  const raw = window.prompt(
                    "Screenshot URL (http or https). The picture shows in this editor only: reports print its address. To show it in a report, add a Screenshot block under Write report.",
                  );
                  if (!raw) return;
                  const src = safeImageUrl(raw);
                  if (!src) return;
                  editor.chain().focus().setImage({ src, alt: "" }).run();
                }}
              >
                Insert screenshot
              </button>
            </div>
          ) : null}
          <EditorContent className="col-span-full min-w-0" editor={editor} />
          <input type="hidden" name={name} value={markdown} readOnly />
        </>
      )}
    </div>
  );
}
