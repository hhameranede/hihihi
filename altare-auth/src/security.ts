export function isTrustedFormOrigin(requestUrl: string, origin: string | null, fetchSite: string | null): boolean {
  if (!origin) return false;
  let expected: string;
  try { expected = new URL(requestUrl).origin; } catch { return false; }
  if (origin !== expected) return false;
  return fetchSite === null || fetchSite === "same-origin";
}
