import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScimDomainsForm, SamlServiceProviderDetails } from "./settings-sections";
import { FederatedSignIn } from "./sign-in-federation";

function wrap(ui: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("FederatedSignIn", () => {
  it("renders provider buttons and the SSO disclosure with the original names", () => {
    wrap(
      <FederatedSignIn
        callbackURL="/dashboard"
        pending={false}
        setPending={() => {}}
        setError={() => {}}
        providers={[{ id: "google", label: "Google", protocol: "social" }]}
      />,
    );
    expect(screen.getByRole("button", { name: "Continue with Google" })).toBeTruthy();
    const toggle = screen.getByRole("button", { name: "Sign in with SSO" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByLabelText("Work email or organisation SSO name")).toBeTruthy();
    const go = screen.getByRole("button", { name: "Continue with SSO" }) as HTMLButtonElement;
    expect(go.disabled).toBe(true);
  });

  it("shows the slug validation message", () => {
    const setError = vi.fn();
    wrap(
      <FederatedSignIn
        callbackURL="/dashboard"
        pending={false}
        setPending={() => {}}
        setError={setError}
        providers={[]}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Sign in with SSO" }));
    fireEvent.change(screen.getByLabelText("Work email or organisation SSO name"), {
      target: { value: "Not valid!" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Continue with SSO" }));
    expect(setError).toHaveBeenLastCalledWith(
      "Enter your work email or your organisation's SSO name.",
    );
  });
});

describe("settings sections", () => {
  it("lists domains with TXT details and posts add-domain", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({ ok: true, data: { message: "Create a TXT record x" } }),
        { status: 200, headers: { "content-type": "application/json" } },
      ),
    );
    wrap(
      <ScimDomainsForm
        domains={[
          { domain: "corp.example", verified: false, txtName: "_dingodocs-verification.corp.example", txtValue: "dingodocs-domain-verification=t" },
          { domain: "ok.example", verified: true, txtName: "n", txtValue: "v" },
        ]}
      />,
    );
    expect(screen.getByText("Pending verification")).toBeTruthy();
    expect(screen.getByText("Verified")).toBeTruthy();
    expect(screen.getByText("_dingodocs-verification.corp.example")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Remove" })).toHaveLength(2);
    expect(screen.getByRole("button", { name: "Verify" })).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Email domain"), { target: { value: "new.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Add domain" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("Create a TXT record x"));
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/app/authfederation/add-scim-domain");
    expect(JSON.parse(String((init as RequestInit).body))).toEqual({ domain: "new.example" });
    expect(new Headers((init as RequestInit).headers).get("X-DingoDocs-Action")).toBe("1");
  });

  it("renders the SP details labels", () => {
    wrap(
      <SamlServiceProviderDetails
        urls={{ entityId: "e", metadataUrl: "m", acsUrl: "a", loginUrl: "l" }}
      />,
    );
    for (const label of ["SP entity ID (audience)", "ACS URL (HTTP-POST)", "SP metadata URL", "Sign-in URL for this organisation"])
      expect(screen.getByLabelText(label)).toBeTruthy();
  });
});
