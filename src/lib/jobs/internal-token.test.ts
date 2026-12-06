import { describe, expect, it } from "vitest";
import { internalJobToken, verifyInternalJobRequest } from "./internal-token";

const secret = "development-secret-change-before-production";
// Same vector as TestInternalJobTokenMatchesTypeScript in internal/jobs.
const vector =
  "3b6f760cc9e0228a4a69699c54e6b0ebd33e3482b862dfdb13aa0e58fcd9f114";

describe("internal job token", () => {
  it("matches the Go worker's derivation", () => {
    expect(internalJobToken(secret)).toBe(vector);
  });

  it("accepts only the exact bearer token", () => {
    expect(verifyInternalJobRequest(`Bearer ${vector}`, secret)).toBe(true);
    expect(verifyInternalJobRequest(vector, secret)).toBe(false);
    expect(verifyInternalJobRequest(`Bearer ${vector}`, "other-secret")).toBe(
      false,
    );
    expect(verifyInternalJobRequest(`Bearer ${"0".repeat(64)}`, secret)).toBe(
      false,
    );
    expect(verifyInternalJobRequest(null, secret)).toBe(false);
  });

  it("refuses everything without a usable secret", () => {
    expect(internalJobToken(null)).toBeNull();
    expect(verifyInternalJobRequest(`Bearer ${vector}`, null)).toBe(false);
  });
});
