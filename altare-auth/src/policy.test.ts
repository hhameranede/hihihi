import { describe, expect, it } from "vitest";
import { ALLOWED_MCP_EMAIL, isAllowedMcpEmail, normalizeEmail } from "./policy";

describe("Altare single-account policy", () => {
  it("allows only the configured account", () => {
    expect(isAllowedMcpEmail(ALLOWED_MCP_EMAIL)).toBe(true);
  });

  it("normalizes surrounding whitespace and email case", () => {
    expect(isAllowedMcpEmail("  Sameranede@Gmail.com  ")).toBe(true);
    expect(normalizeEmail("  Sameranede@Gmail.com  ")).toBe(ALLOWED_MCP_EMAIL);
  });

  it.each([
    "someone@example.com",
    "sameranede+other@gmail.com",
    "sameranede@googlemail.com",
    "",
    null,
    undefined,
    123
  ])("rejects every other identity (%s)", (email) => {
    expect(isAllowedMcpEmail(email)).toBe(false);
  });
});
