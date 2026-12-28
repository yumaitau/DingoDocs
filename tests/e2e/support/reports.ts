import type { Page } from "@playwright/test";

/** The Open link on the Reports list row with this title. */
export function openReportLink(page: Page, title: string) {
  return page
    .locator("div")
    .filter({ has: page.getByText(title, { exact: true }) })
    .filter({ has: page.getByRole("link", { name: "Open", exact: true }) })
    .last() // the innermost match is the row itself
    .getByRole("link", { name: "Open", exact: true });
}
