import { applyD1Migrations, reset } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import type { D1Migration } from "@cloudflare/vitest-plugin";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type AuthTestEnv = {
  AUTH_DB: D1Database;
  TEST_MIGRATIONS: D1Migration[];
};

type AuthWorkerExports = {
  default: {
    fetch(request: Request | string | URL): Promise<Response>;
  };
};

const authEnv = env as unknown as AuthTestEnv;
const authWorker = exports as unknown as AuthWorkerExports;
const AUTH_ORIGIN = "https://auth.test";
const AUTHORIZED_EMAIL = "sameranede@gmail.com";
const TEST_PASSWORD = "integration-test-password";

async function issueCsrf(path: string): Promise<string> {
  const response = await authWorker.default.fetch(`${AUTH_ORIGIN}${path}`);
  expect(response.status).toBe(200);
  const html = await response.text();
  const token = /name="csrf_token" value="([^"]+)"/.exec(html)?.[1];
  if (!token) throw new Error(`Page ${path} did not issue a CSRF token`);
  return token;
}

function signupRequest(csrfToken: string, email = AUTHORIZED_EMAIL): Request {
  return new Request(`${AUTH_ORIGIN}/signup`, {
    method: "POST",
    headers: {
      origin: AUTH_ORIGIN,
      "sec-fetch-site": "same-origin",
      "content-type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      csrf_token: csrfToken,
      email,
      password: TEST_PASSWORD
    })
  });
}

async function signup(csrfToken: string): Promise<Response> {
  return authWorker.default.fetch(signupRequest(csrfToken));
}

describe("Altare Auth Workerd + D1 integration", () => {
  beforeEach(async () => {
    await applyD1Migrations(authEnv.AUTH_DB, authEnv.TEST_MIGRATIONS);
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await reset();
  });

  it("consumes a CSRF token once and rejects its replay", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ id: "resend-test-message" })
    );

    const csrf = await issueCsrf("/signup");
    const first = await signup(csrf);
    expect(first.status).toBe(200);
    expect(await first.text()).toContain("Check your email");

    const replay = await signup(csrf);
    expect(replay.status).toBe(403);
    expect(await replay.json()).toEqual({ error: "csrf_rejected" });

    const user = await authEnv.AUTH_DB.prepare(
      "SELECT email FROM users WHERE email=?"
    ).bind(AUTHORIZED_EMAIL).first<{ email: string }>();
    expect(user?.email).toBe(AUTHORIZED_EMAIL);
  });

  it("rejects registration for every email outside the owner allowlist", async () => {
    const csrf = await issueCsrf("/signup");
    const response = await authWorker.default.fetch(
      signupRequest(csrf, "unauthorized@example.com")
    );

    expect(response.status).toBe(200);
    expect(await response.text()).toContain("restricted to the authorized account");
    const users = await authEnv.AUTH_DB.prepare(
      "SELECT COUNT(*) AS count FROM users"
    ).first<{ count: number }>();
    expect(users?.count).toBe(0);
  });

  it("enforces the IP and email signup windows under concurrent requests", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ id: "resend-test-message" })
    );

    const tokens = await Promise.all(
      Array.from({ length: 8 }, () => issueCsrf("/signup"))
    );
    const responses = await Promise.all(tokens.map(token => signup(token)));
    const statuses = responses.map(response => response.status);

    expect(statuses.filter(status => status === 429)).toHaveLength(5);
    expect(statuses.every(status => status === 200 || status === 429)).toBe(true);

    const rateLimit = await authEnv.AUTH_DB.prepare(
      "SELECT hit_count FROM auth_rate_limits WHERE bucket_hash IS NOT NULL"
    ).all<{ hit_count: number }>();
    expect(rateLimit.results.length).toBeGreaterThan(0);
  });

  it("allows only one concurrent consumer of an email verification token", async () => {
    let verificationUrl: URL | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const payload = JSON.parse(String(init?.body)) as { html: string };
      const href = /href="([^"]+)"/.exec(payload.html)?.[1];
      if (!href) throw new Error("Resend payload did not contain a verification URL");
      verificationUrl = new URL(href);
      return Response.json({ id: "resend-test-message" });
    });

    const csrf = await issueCsrf("/signup");
    const created = await signup(csrf);
    expect(created.status).toBe(200);
    expect(verificationUrl).toBeDefined();

    const results = await Promise.all([
      authWorker.default.fetch(verificationUrl!.toString()),
      authWorker.default.fetch(verificationUrl!.toString())
    ]);
    const bodies = await Promise.all(results.map(response => response.text()));

    expect(bodies.filter(body => body.includes("Email verified"))).toHaveLength(1);
    expect(bodies.filter(body => body.includes("invalid or expired"))).toHaveLength(1);

    const user = await authEnv.AUTH_DB.prepare(
      "SELECT email_verified_at FROM users WHERE email=?"
    ).bind(AUTHORIZED_EMAIL).first<{ email_verified_at: string | null }>();
    expect(user?.email_verified_at).toBeTruthy();
  });

  it("creates, uses, and revokes a login session through the browser routes", async () => {
    let verificationUrl: URL | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const payload = JSON.parse(String(init?.body)) as { html: string };
      const href = /href="([^"]+)"/.exec(payload.html)?.[1];
      if (!href) throw new Error("Resend payload did not contain a verification URL");
      verificationUrl = new URL(href);
      return Response.json({ id: "resend-test-message" });
    });

    const signupToken = await issueCsrf("/signup");
    expect((await signup(signupToken)).status).toBe(200);
    expect(verificationUrl).toBeDefined();
    const verification = await authWorker.default.fetch(verificationUrl!.toString());
    expect(verification.status).toBe(200);
    expect(await verification.text()).toContain("Email verified");
    const verifiedUser = await authEnv.AUTH_DB.prepare(
      "SELECT email_verified_at FROM users WHERE email=?"
    ).bind(AUTHORIZED_EMAIL).first<{ email_verified_at: string | null }>();
    expect(verifiedUser?.email_verified_at).toBeTruthy();

    const loginToken = await issueCsrf("/login");
    const login = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        origin: AUTH_ORIGIN,
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        csrf_token: loginToken,
        email: AUTHORIZED_EMAIL,
        password: TEST_PASSWORD,
        return_to: "/connections"
      })
    }));

    expect(login.status, await login.clone().text()).toBe(303);
    expect(login.headers.get("location")).toContain("/connections");
    const sessionCookie = login.headers.get("set-cookie")?.split(";")[0];
    expect(sessionCookie).toMatch(/^altare_session=/);

    const connections = await authWorker.default.fetch(new Request(
      `${AUTH_ORIGIN}/connections`,
      { headers: { cookie: sessionCookie! } }
    ));
    expect(connections.status).toBe(200);
    expect(await connections.text()).toContain("Connected MCP clients");

    const logoutPage = await authWorker.default.fetch(new Request(
      `${AUTH_ORIGIN}/logout`,
      { redirect: "manual", headers: { cookie: sessionCookie! } }
    ));
    expect(logoutPage.status).toBe(200);
    const logoutHtml = await logoutPage.text();
    const logoutToken = /name="csrf_token" value="([^"]+)"/.exec(logoutHtml)?.[1];
    expect(logoutToken).toBeTruthy();

    const logout = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/logout`, {
      method: "POST",
      redirect: "manual",
      headers: {
        origin: AUTH_ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: sessionCookie!,
        "content-type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({ csrf_token: logoutToken! })
    }));
    expect(logout.status).toBe(303);
    expect(logout.headers.get("set-cookie")).toContain("Max-Age=0");

    const afterLogout = await authWorker.default.fetch(new Request(
      `${AUTH_ORIGIN}/connections`,
      { redirect: "manual", headers: { cookie: sessionCookie! } }
    ));
    expect(afterLogout.status).toBe(302);
    expect(afterLogout.headers.get("location")).toContain("/login");

    const sessions = await authEnv.AUTH_DB.prepare(
      "SELECT COUNT(*) AS count FROM auth_sessions"
    ).first<{ count: number }>();
    expect(sessions?.count).toBe(0);
  });
  it("rejects a session after its stored expiry time", async () => {
    let verificationUrl: URL | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const payload = JSON.parse(String(init?.body)) as { html: string };
      const href = /href="([^"]+)"/.exec(payload.html)?.[1];
      if (!href) throw new Error("Resend payload did not contain a verification URL");
      verificationUrl = new URL(href);
      return Response.json({ id: "resend-test-message" });
    });

    const signupToken = await issueCsrf("/signup");
    expect((await signup(signupToken)).status).toBe(200);
    expect(verificationUrl).toBeDefined();
    expect((await authWorker.default.fetch(verificationUrl!.toString())).status).toBe(200);

    const loginToken = await issueCsrf("/login");
    const login = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        origin: AUTH_ORIGIN,
        "sec-fetch-site": "same-origin",
        "content-type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        csrf_token: loginToken,
        email: AUTHORIZED_EMAIL,
        password: TEST_PASSWORD,
        return_to: "/connections"
      })
    }));
    expect(login.status).toBe(303);
    const sessionCookie = login.headers.get("set-cookie")?.split(";")[0];
    expect(sessionCookie).toMatch(/^altare_session=/);

    await authEnv.AUTH_DB.prepare(
      "UPDATE auth_sessions SET expires_at=?"
    ).bind(new Date(Date.now() - 60_000).toISOString()).run();

    const expiredSession = await authWorker.default.fetch(new Request(
      `${AUTH_ORIGIN}/connections`,
      { redirect: "manual", headers: { cookie: sessionCookie! } }
    ));
    expect(expiredSession.status).toBe(302);
    expect(expiredSession.headers.get("location")).toContain("/login");
  });

});
