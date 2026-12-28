// @vitest-environment jsdom
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { Markdown } from "./markdown";

afterEach(cleanup);

const html = (text: string) =>
  render(<Markdown>{text}</Markdown>).container.firstElementChild!;

describe("Markdown", () => {
  it("formats what the finding editor writes", () => {
    const root = html(
      [
        "## Root cause",
        "",
        "Any customer can read **another customer's *paid* invoices** with `GET /api`.",
        "",
        "> Vendor confirmed",
        "",
        "1. Sign in",
        "",
        "2. Export:",
        "   - as CSV",
        "   - as PDF",
        "",
        "| Role | Result |",
        "| --- | --- |",
        "| Viewer | `a|b` **200** |",
        "",
        "```",
        "**not bold** <b>",
        "```",
        "",
        "See [the advisory](https://vendor.example.test/a?b=1&c=2).",
      ].join("\n"),
    );
    expect(root.querySelector("strong")).toHaveTextContent(
      "another customer's paid invoices",
    );
    expect(root.querySelector("strong em")).toHaveTextContent("paid");
    expect(screen.getByText("GET /api").tagName).toBe("CODE");
    expect(screen.getByText("Root cause")).toHaveClass("font-semibold");
    expect(screen.getByText("Vendor confirmed")).toHaveClass("italic");
    const steps = root.querySelector("ol")!;
    expect(steps.children).toHaveLength(2);
    expect(within(steps).getByText("as PDF").tagName).toBe("LI");
    expect(
      within(screen.getByRole("table"))
        .getAllByRole("cell")
        .map((cell) => cell.textContent),
    ).toEqual(["Viewer", "a|b 200"]);
    expect(root.querySelector("pre")).toHaveTextContent("**not bold** <b>");
    const link = screen.getByRole("link", { name: "the advisory" });
    expect(link).toHaveAttribute(
      "href",
      "https://vendor.example.test/a?b=1&c=2",
    );
    expect(link).toHaveAttribute("rel", "noopener noreferrer nofollow");
  });

  it.each([
    "snake_case and __init__",
    "2 * 3 * 4",
    "*.log and *.bak",
    "/var/log/*.log",
    "find / -name *secret*.txt",
    "C:\\temp\\*foo*\\x",
    "Accept: */*",
    "a | b",
    "# whoami\nroot",
    "> GET / HTTP/1.1\n> Host: app.example.test",
    "P*ssw*rd and pa**ss**word",
    "[x](javascript:alert(1))",
    "[x](/relative)",
    "![shot](https://a.test/x.png)",
    "**unclosed",
    "`unclosed",
  ])("leaves %j as typed", (text) => {
    const root = html(text);
    expect(root.textContent).toBe(text);
    expect(root.querySelector("a, strong, em, code, ul, ol, table")).toBeNull();
  });

  it("never turns text into markup", () => {
    const text =
      "<script>alert(1)</script> **<img src=x onerror=alert(1)>** `</code><b>`";
    const root = html(text);
    expect(root.querySelector("script, img, b")).toBeNull();
    expect(root.textContent).toContain("<img src=x onerror=alert(1)>");
  });

  it("stays quick on long unmatched markers", () => {
    const started = performance.now();
    for (const piece of ["**a ", "*a ", "[a ", "`", "| ", "- "])
      html(piece.repeat(20_000 / piece.length));
    expect(performance.now() - started).toBeLessThan(5_000);
  });
});
