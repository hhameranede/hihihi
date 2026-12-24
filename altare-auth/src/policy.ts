export const ALLOWED_MCP_EMAIL = "sameranede@gmail.com";

export function normalizeEmail(value: unknown): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

export function isAllowedMcpEmail(value: unknown): boolean {
  return normalizeEmail(value) === ALLOWED_MCP_EMAIL;
}
