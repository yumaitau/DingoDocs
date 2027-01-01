import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it } from "vitest";
import { DetectionCoverageNotice } from "./detection-coverage";

afterEach(cleanup);

it("tells staff which entries the report leaves out", () => {
  render(
    <MemoryRouter>
      <DetectionCoverageNotice
        coverage={{
          included: 1,
          staffOnly: 3,
          staffOnlyMissed: 2,
          withdrawn: 1,
          outdated: true,
        }}
        engagementId="eng-1"
        canRefresh
      />
    </MemoryRouter>,
  );
  const notice = screen.getByRole("region", {
    name: "Detection in this report",
  });
  expect(notice).toHaveTextContent(
    "The detection section counts 1 log entry. Only entries marked client visible are included.",
  );
  expect(screen.getByRole("status")).toHaveTextContent(
    "3 log entries on this engagement are staff only and not counted in the report, 2 recorded as missed. The report does not tell the client.",
  );
  expect(notice).toHaveTextContent(
    "1 counted entry is no longer client visible, so the client's copy leaves it out.",
  );
  expect(notice).toHaveTextContent("Use Refresh findings");
  expect(
    screen.getByRole("link", { name: "Open the operation log" }),
  ).toHaveAttribute("href", "/engagements/eng-1?view=timeline");
});

it("stays quiet when nothing is left out", () => {
  render(
    <DetectionCoverageNotice
      coverage={{
        included: 0,
        staffOnly: 0,
        staffOnlyMissed: 0,
        withdrawn: 0,
        outdated: false,
      }}
      canRefresh={false}
    />,
  );
  expect(screen.getByText(/counts no log entries\./)).toBeVisible();
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("link")).toBeNull();
});
