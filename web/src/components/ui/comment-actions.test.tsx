import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CommentActions } from "./comment-actions";

function stubFetch(status: number, body: unknown) {
  const fetchMock = vi.fn(
    async (_url: string, _init?: RequestInit) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      }),
  );
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => vi.unstubAllGlobals());

const comment = { id: "c1", body: "Frist draft", canEdit: true };

describe("CommentActions", () => {
  it("shows nothing when the viewer may not change the comment", () => {
    const { container } = render(
      <CommentActions
        comment={{ ...comment, canEdit: false }}
        onChanged={vi.fn()}
      />,
    );
    expect(container).toBeEmptyDOMElement();
  });

  it("saves corrected text and closes the form", async () => {
    const fetchMock = stubFetch(200, { ok: true });
    const onChanged = vi.fn();
    render(<CommentActions comment={comment} onChanged={onChanged} />);
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    fireEvent.change(screen.getByLabelText("Edit comment"), {
      target: { value: "First draft" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save comment" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(fetchMock.mock.calls[0][0]).toBe("/api/app/portal/comments/c1/edit");
    expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
      body: "First draft",
    });
    await screen.findByRole("button", { name: "Edit" });
  });

  it("asks before removing and explains a refusal", async () => {
    const fetchMock = stubFetch(422, {
      error: { code: "action_failed", message: "This comment has replies" },
    });
    const onChanged = vi.fn();
    render(
      <CommentActions
        comment={{ ...comment, canRemove: true }}
        onChanged={onChanged}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Remove comment" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This comment has replies",
    );
    expect(onChanged).not.toHaveBeenCalled();
  });
});
