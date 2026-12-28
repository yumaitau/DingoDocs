// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CheckboxList } from "./checkbox-list";

afterEach(cleanup);

const hosts = (count: number) =>
  Array.from({ length: count }, (_, index) => ({
    value: `id-${count - index}`,
    label: `node ${count - index}`,
  }));

function renderList(count: number) {
  const onSubmit = vi.fn((event) => event.preventDefault());
  const { container } = render(
    <form onSubmit={onSubmit}>
      <CheckboxList label="Linked assets" name="ids" options={hosts(count)} />
    </form>,
  );
  const form = container.querySelector("form")!;
  return {
    form,
    onSubmit,
    submitted: () => new FormData(form).getAll("ids"),
  };
}

describe("CheckboxList", () => {
  it("shows a short list in natural order without a search box", () => {
    renderList(11);
    expect(screen.queryByRole("searchbox")).toBeNull();
    const labels = screen
      .getAllByRole("checkbox")
      .map((box) => box.closest("label")!.textContent);
    expect(labels.slice(0, 3)).toEqual(["node 1", "node 2", "node 3"]);
    expect(labels.at(-1)).toBe("node 11");
  });

  it("keeps ticked options that a later search hides", () => {
    const { submitted, onSubmit } = renderList(40);
    fireEvent.click(screen.getByLabelText("node 7"));
    const search = screen.getByRole("searchbox", {
      name: "Search linked assets",
    });
    fireEvent.change(search, { target: { value: "node 3" } });
    expect(screen.getByLabelText("node 7")).not.toBeVisible();
    expect(screen.getByLabelText("node 31")).toBeVisible();
    // node 3 and node 30 to 39
    fireEvent.click(screen.getByRole("button", { name: "Select 11 shown" }));
    expect(screen.getByRole("status")).toHaveTextContent("12 of 40 selected");
    expect(submitted()).toHaveLength(12);
    expect(submitted()).toContain("id-7");
    fireEvent.change(search, { target: { value: "printer" } });
    expect(screen.getByText("Nothing matches.")).toBeVisible();
    expect(fireEvent.keyDown(search, { key: "Enter" })).toBe(false);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("clears the count and search when the form resets", async () => {
    const { form, submitted } = renderList(20);
    fireEvent.change(screen.getByRole("searchbox"), {
      target: { value: "node 2" },
    });
    fireEvent.click(screen.getByLabelText("node 2"));
    expect(screen.getByRole("status")).toHaveTextContent("1 of 20 selected");
    form.reset();
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent("0 of 20 selected"),
    );
    expect(screen.getByRole("searchbox")).toHaveValue("");
    expect(submitted()).toEqual([]);
  });
});
