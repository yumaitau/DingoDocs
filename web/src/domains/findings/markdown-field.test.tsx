// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { Editor } from "@tiptap/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  htmlToMarkdown,
  markdownEditorExtensions,
  MarkdownField,
  markdownToHtml,
  sameMarkdown,
} from "./markdown-field";

const markdown = [
  "## Evidence",
  "Login page accepts **weak** passwords.",
  "![Login screen](https://evidence.example/shot.png)",
  "- First step",
  "- See [advisory](https://example.com/advisory)",
].join("\n\n");

let editor: Editor | null = null;
afterEach(() => {
  editor?.destroy();
  editor = null;
});

describe("MarkdownField conversion", () => {
  it("keeps screenshots through the Tiptap editor round trip", () => {
    editor = new Editor({
      extensions: markdownEditorExtensions(),
      content: markdownToHtml(markdown),
    });
    const html = editor.getHTML();
    expect(html).toContain('src="https://evidence.example/shot.png"');
    expect(htmlToMarkdown(html)).toContain(
      "![Login screen](https://evidence.example/shot.png)",
    );

    // Simulate the first keystroke: content must survive an edit.
    editor.commands.insertContentAt(1, "X");
    expect(htmlToMarkdown(editor.getHTML())).toContain(
      "![Login screen](https://evidence.example/shot.png)",
    );
  });

  it("inserts a screenshot with setImage", () => {
    editor = new Editor({
      extensions: markdownEditorExtensions(),
      content: markdownToHtml("Intro"),
    });
    editor
      .chain()
      .focus("end")
      .setImage({ src: "https://evidence.example/new.png", alt: "" })
      .run();
    expect(htmlToMarkdown(editor.getHTML())).toContain(
      "![](https://evidence.example/new.png)",
    );
  });

  it("registers Link only once", () => {
    const names = markdownEditorExtensions().map((extension) => extension.name);
    editor = new Editor({ extensions: markdownEditorExtensions() });
    const registered = editor.extensionManager.extensions.map(
      (extension) => extension.name,
    );
    expect(names).toContain("image");
    expect(registered.filter((name) => name === "link")).toHaveLength(1);
  });

  it("drops non-http image sources", () => {
    expect(markdownToHtml("![x](javascript:alert(1))")).not.toContain("<img");
  });

  it("drops malformed or script links during markdown and HTML conversion", () => {
    expect(markdownToHtml("[click](https:evil.example)")).not.toContain("<a ");
    expect(markdownToHtml("[empty](https://)")).not.toContain("<a ");
    expect(
      htmlToMarkdown('<p><a href="javascript:alert(1)">Click</a></p>'),
    ).toBe("Click");
    expect(
      htmlToMarkdown('<p><a href="/\\evil.example">Backslash</a></p>'),
    ).toBe("Backslash");
    expect(
      htmlToMarkdown('<p><a href="https://example.com/ref">Ref</a></p>'),
    ).toBe("[Ref](https://example.com/ref)");
  });

  it("preserves formatting tokens inside link URLs without corrupting href", () => {
    const html = markdownToHtml(
      "Check [**bold** link](https://example.com/*wild*/`code`?a=1&b=2)",
    );
    expect(html).toContain(
      'href="https://example.com/*wild*/%60code%60?a=1&amp;b=2"',
    );
    expect(html).toContain("<strong>bold</strong> link</a>");
  });

  it("parses HTML inertly in htmlToMarkdown without executing inline handlers", () => {
    const marker = "__dingodocs_xss_probe__";
    const result = htmlToMarkdown(
      `<p>Safe</p><img src="https://example.invalid/x.png" onerror="window.${marker}=true" />`,
    );
    expect(result).toContain("Safe");
    expect(
      (window as unknown as Record<string, unknown>)[marker],
    ).toBeUndefined();
  });

  it("round-trips fenced code blocks without injecting blank lines", () => {
    const fenced = "```\ncurl -i https://example.test/api\n```";
    const html = markdownToHtml(fenced);
    expect(html).toBe(
      "<pre><code>curl -i https://example.test/api</code></pre>",
    );
    expect(htmlToMarkdown(html)).toBe(fenced);
  });

  it("preserves asterisks and link syntax inside inline code spans", () => {
    const line =
      "Run `SELECT * FROM users WHERE a * b` and `[doc](https://example.test)` with **bold**";
    const html = markdownToHtml(line);
    expect(html).toBe(
      "<p>Run <code>SELECT * FROM users WHERE a * b</code> and <code>[doc](https://example.test)</code> with <strong>bold</strong></p>",
    );
    expect(htmlToMarkdown(html)).toBe(line);
  });

  it("normalises newlines and closing brackets in image alt text", () => {
    expect(
      htmlToMarkdown(
        '<img alt="Line 1\nLine 2]" src="https://evidence.example/shot.png" />',
      ),
    ).toBe("![Line 1 Line 2](https://evidence.example/shot.png)");
  });

  // What an author keeps after typing one word elsewhere in the field.
  const afterEdit = (source: string) => {
    editor = new Editor({
      extensions: markdownEditorExtensions(),
      content: markdownToHtml(`${source}\n\nEnd`),
      parseOptions: { preserveWhitespace: "full" },
    });
    editor.commands.insertContentAt(editor.state.doc.content.size - 1, "!");
    const result = htmlToMarkdown(editor.getHTML());
    editor.destroy();
    editor = null;
    expect(result.endsWith("\n\nEnd!")).toBe(true);
    return result.slice(0, -"\n\nEnd!".length);
  };

  it.each([
    ["a table", "| Role | Actual |\n| --- | --- |\n| Viewer   | 200 |"],
    ["numbered steps", "1. Sign in\n2. Export\n3. Compare"],
    ["steps that start later", "4. Export\n5. Compare"],
    ["nested lists", "- one\n  - two\n    - three\n- four"],
    ["steps with nested bullets", "1. Sign in\n   - as A\n   - as B\n2. Go"],
    ["a wrapped list item", "- first line\n  second line\n- next"],
    [
      "code inside a step",
      "1. Run:\n   ```\n   for x in *; do\n     - x\n\n   done\n   ```\n2. Compare",
    ],
    ["a code language", "```http\nGET /  HTTP/1.1\n\n  indented\n```"],
    ["a longer fence", "````\n```\ninner\n```\n````"],
    ["line breaks", "Host: a\nPath: /b\n    indented"],
    ["a bare domain link", "See [the guide](https://example.com) now."],
    ["a quote with a list", "> Vendor note\n>\n> - patched\n> - tested"],
    ["headings", "# One\n\n## Two\n\ntext\n\n### Three"],
    ["typed characters", "/var/log/*.log, 2 * 3 * 4, a_b_c, <b> & \\*x\\*"],
    ["a comment line", "Run this:\n# not a heading\nls"],
    ["mixed emphasis", "**bold *and* more** and ***both***"],
  ])("keeps %s exactly when other text is edited", (_, source) => {
    expect(afterEdit(source)).toBe(source);
  });

  it("repairs steps that an earlier save renumbered", () => {
    expect(afterEdit("1. Sign in\n\n1. Export\n\n1. Compare")).toBe(
      "1. Sign in\n2. Export\n3. Compare",
    );
  });

  it("treats spacing around lists as unimportant, but not lost content", () => {
    expect(sameMarkdown("Steps:\n- a\n\n- b", "Steps:\n\n* a\n* b")).toBe(true);
    expect(sameMarkdown("a\nb", "a\n\nb")).toBe(false);
    expect(sameMarkdown("2. a\n5. b", "2. a\n3. b")).toBe(false);
    expect(sameMarkdown("```sh\na\n```", "```\na\n```")).toBe(false);
  });

  const formValue = (container: HTMLElement) =>
    new FormData(container.querySelector("form")!).get("detail");

  it("submits untouched text exactly as stored", async () => {
    const stored = "Steps:\n* a\n\n* b  \n\n\n1. x\n1. y\n";
    const { container } = render(
      <form>
        <MarkdownField name="detail" label="Detail" defaultValue={stored} />
      </form>,
    );
    await waitFor(() =>
      expect(container.querySelector(".ProseMirror")).not.toBeNull(),
    );
    expect(formValue(container)).toBe(stored);
    expect(container.querySelector("textarea")).toBeNull();
  });

  it("does not report loading or replacing saved content as an edit", async () => {
    const onEdit = vi.fn();
    const field = (value: string) => (
      <MarkdownField
        name="detail"
        label="Detail"
        defaultValue={value}
        onEdit={onEdit}
      />
    );
    const { container, rerender } = render(field("First version"));
    await waitFor(() =>
      expect(container.querySelector(".ProseMirror")).toHaveTextContent(
        "First version",
      ),
    );
    rerender(field("Second version"));
    await waitFor(() =>
      expect(container.querySelector(".ProseMirror")).toHaveTextContent(
        "Second version",
      ),
    );
    expect(onEdit).not.toHaveBeenCalled();
  });

  it("offers the Markdown source when the visual editor would lose text", async () => {
    const stored = "2. second\n5. fifth";
    const { container } = render(
      <form>
        <MarkdownField name="detail" label="Detail" defaultValue={stored} />
      </form>,
    );
    const source = await screen.findByRole("textbox", { name: "Detail" });
    await waitFor(() =>
      expect(container.querySelector("textarea")).not.toBeNull(),
    );
    expect(screen.getByText(/cannot keep/)).toBeVisible();
    expect(source).toBeDefined();
    expect(formValue(container)).toBe(stored);
    fireEvent.change(container.querySelector("textarea")!, {
      target: { value: `${stored}\n6. sixth` },
    });
    expect(formValue(container)).toBe(`${stored}\n6. sixth`);
  });

  it("disables visual editing and hides Insert screenshot when disabled", async () => {
    const { container } = render(
      <form>
        <MarkdownField
          name="detail"
          label="Detail"
          defaultValue="Locked narrative"
          disabled
        />
      </form>,
    );
    await waitFor(() =>
      expect(container.querySelector(".ProseMirror")).not.toBeNull(),
    );
    expect(container.querySelector(".ProseMirror")).toHaveAttribute(
      "contenteditable",
      "false",
    );
    expect(
      screen.queryByRole("button", { name: "Insert screenshot" }),
    ).toBeNull();
  });
});
