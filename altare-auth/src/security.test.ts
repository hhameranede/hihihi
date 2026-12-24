import { describe, expect, it } from "vitest";
import { isTrustedFormOrigin } from "./security";

describe("form origin protection", () => {
  const url = "https://auth.example.com/login";
  it("accepts an exact same-origin browser form POST", () => {
    expect(isTrustedFormOrigin(url, "https://auth.example.com", "same-origin")).toBe(true);
  });
  it("accepts a same-origin request when Fetch Metadata is unavailable", () => {
    expect(isTrustedFormOrigin(url, "https://auth.example.com", null)).toBe(true);
  });
  it("rejects missing Origin headers", () => {
    expect(isTrustedFormOrigin(url, null, "same-origin")).toBe(false);
  });
  it("rejects cross-origin requests", () => {
    expect(isTrustedFormOrigin(url, "https://attacker.example", "cross-site")).toBe(false);
  });
  it("rejects same-origin header paired with cross-site fetch metadata", () => {
    expect(isTrustedFormOrigin(url, "https://auth.example.com", "cross-site")).toBe(false);
  });
  it("rejects malformed request URLs", () => {
    expect(isTrustedFormOrigin("not a URL", "https://auth.example.com", null)).toBe(false);
  });
});
