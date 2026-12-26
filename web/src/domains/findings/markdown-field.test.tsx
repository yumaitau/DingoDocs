// @vitest-environment jsdom
import { Editor } from "@tiptap/react";
import { afterEach, describe, expect, it } from "vitest";
import {
  htmlToMarkdown,
  markdownEditorExtensions,
  markdownToHtml,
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
});
