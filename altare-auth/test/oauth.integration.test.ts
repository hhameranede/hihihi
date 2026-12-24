import { applyD1Migrations, reset } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type OAuthTestEnv = {
  AUTH_DB: D1Database;
  TEST_MIGRATIONS: import("@cloudflare/vitest-plugin").D1Migration[];
  OAUTH_ISSUER: string;
  MCP_RESOURCE: string;
  OAUTH_KV: KVNamespace;
  AUTH_KV_PROBE_TEST: {
    fetch(request: Request): Promise<Response>;
  };
};

type AuthWorkerExports = {
  default: {
    fetch(request: Request | string | URL): Promise<Response>;
    validateToken(
      resource: string,
      token: string
    ): Promise<{
      props?: { userId?: string; email?: string };
      scope?: string[];
      audience?: string;
    } | null>;
  };
};

const authEnv = env as unknown as OAuthTestEnv;
const authWorker = exports as unknown as AuthWorkerExports;
const AUTH_ORIGIN = authEnv.OAUTH_ISSUER;
const AUTHORIZED_EMAIL = "sameranede@gmail.com";
const TEST_PASSWORD = "integration-test-password";
const MCP_RESOURCE = authEnv.MCP_RESOURCE;
const CLIENT_ID = "https://client.test/oauth-client.json";
const REDIRECT_URI = "https://client.test/callback";

function cookiePairs(response: Response): string[] {
  const headers = response.headers as Headers & { getSetCookie?: () => string[] };
  const values = headers.getSetCookie?.() ?? [response.headers.get("set-cookie") ?? ""];
  return values
    .map(value => value.split(";")[0]?.trim() ?? "")
    .filter(value => value.length > 0 && !value.endsWith("="));
}

function cookieHeader(...groups: string[][]): string {
  return groups.flat().join("; ");
}

function csrfFrom(html: string): string {
  const token = /name="csrf_token" value="([^"]+)"/.exec(html)?.[1];
  if (!token) throw new Error("Expected a CSRF token in the HTML response");
  return token;
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

function randomBase64Url(bytes = 32): string {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...data))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function pkcePair() {
  const verifier = randomBase64Url(48);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
  return { verifier, challenge };
}

async function createOwnerSession() {
  let verificationUrl: URL | undefined;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url === "https://api.resend.com/emails") {
      const payload = JSON.parse(String(init?.body)) as { html: string };
      const href = /href="([^"]+)"/.exec(payload.html)?.[1];
      if (!href) throw new Error("Resend payload did not contain a verification URL");
      verificationUrl = new URL(href);
      return Response.json({ id: "resend-test-message" });
    }
    if (url === CLIENT_ID) {
      return Response.json({
        client_id: CLIENT_ID,
        client_name: "Altare OAuth Integration Client",
        redirect_uris: [REDIRECT_URI],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none"
      }, { headers: { "content-type": "application/json" } });
    }
    return new Response("Unexpected outbound request in isolated OAuth test", { status: 502 });
  });

  const signupPage = await authWorker.default.fetch(`${AUTH_ORIGIN}/signup`);
  const signupToken = csrfFrom(await signupPage.text());
  const signup = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/signup`, {
    method: "POST",
    headers: {
      origin: AUTH_ORIGIN,
      "sec-fetch-site": "same-origin",
      "content-type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      csrf_token: signupToken,
      email: AUTHORIZED_EMAIL,
      password: TEST_PASSWORD
    })
  }));
  expect(signup.status).toBe(200);
  expect(verificationUrl).toBeDefined();
  expect(verificationUrl!.origin).toBe(AUTH_ORIGIN);

  const verification = await authWorker.default.fetch(verificationUrl!.toString());
  expect(verification.status).toBe(200);
  expect(await verification.text()).toContain("Email verified");

  const loginPage = await authWorker.default.fetch(`${AUTH_ORIGIN}/login`);
  const loginToken = csrfFrom(await loginPage.text());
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
  const sessionCookie = cookiePairs(login).find(value => value.startsWith("altare_session="));
  expect(sessionCookie).toBeTruthy();
  return sessionCookie!;
}

async function beginAuthorization(sessionCookie: string, state: string, verifier: string, challenge: string, extraCookies: string[] = []) {
  const authorizeUrl = new URL(`${AUTH_ORIGIN}/authorize`);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", CLIENT_ID);
  authorizeUrl.searchParams.set("redirect_uri", REDIRECT_URI);
  authorizeUrl.searchParams.set("scope", "mcp:read mcp:write");
  authorizeUrl.searchParams.set("state", state);
  authorizeUrl.searchParams.set("code_challenge", challenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");
  authorizeUrl.searchParams.set("resource", MCP_RESOURCE);

  const consentPage = await authWorker.default.fetch(new Request(authorizeUrl, {
    headers: { cookie: cookieHeader([sessionCookie], extraCookies) },
    redirect: "manual"
  }));
  return { consentPage, authorizeUrl };
}

async function approveConsent(sessionCookie: string, consentPage: Response) {
  const html = await consentPage.text();
  const handle = /name="handle" value="([^"]+)"/.exec(html)?.[1];
  if (!handle) throw new Error("OAuth consent handle was not rendered");
  const csrf = csrfFrom(html);
  const consentCookies = cookiePairs(consentPage);
  const response = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/authorize`, {
    method: "POST",
    redirect: "manual",
    headers: {
      origin: AUTH_ORIGIN,
      "sec-fetch-site": "same-origin",
      cookie: cookieHeader([sessionCookie], consentCookies),
      "content-type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams([
      ["csrf_token", csrf],
      ["handle", handle],
      ["decision", "allow"],
      ["scope", "mcp:read"],
      ["scope", "mcp:write"]
    ])
  }));
  expect(response.status).toBe(302);
  const location = response.headers.get("location");
  if (!location) throw new Error("OAuth consent did not redirect to the client");
  return { response, location: new URL(location), rememberedCookies: cookiePairs(response) };
}

async function exchangeAuthorizationCode(code: string, verifier: string) {
  return authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: CLIENT_ID,
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
      resource: MCP_RESOURCE
    })
  }));
}

describe("Altare OAuth 2.1 Workerd integration", () => {
  beforeEach(async () => {
    await applyD1Migrations(authEnv.AUTH_DB, authEnv.TEST_MIGRATIONS);
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await reset();
  });

  it("publishes authorization-server metadata with PKCE S256 and the owner MCP scopes", async () => {
    const response = await authWorker.default.fetch(
      `${AUTH_ORIGIN}/.well-known/oauth-authorization-server`
    );
    expect(response.status).toBe(200);
    const metadata = await response.json() as Record<string, unknown>;
    expect(metadata.issuer).toBe(AUTH_ORIGIN);
    expect(metadata.authorization_endpoint).toBe(`${AUTH_ORIGIN}/authorize`);
    expect(metadata.token_endpoint).toBe(`${AUTH_ORIGIN}/oauth/token`);
    expect(metadata.revocation_endpoint).toBe(`${AUTH_ORIGIN}/oauth/token`);
    expect(metadata.code_challenge_methods_supported).toContain("S256");
    expect(metadata.scopes_supported).toEqual(expect.arrayContaining(["mcp:read", "mcp:write"]));
    expect(metadata.client_id_metadata_document_supported).toBe(true);
  });

  it("completes CIMD authorization + PKCE, validates tokens, remembers consent, and revokes grants", async () => {
    const sessionCookie = await createOwnerSession();
    const firstPkce = await pkcePair();
    const first = await beginAuthorization(
      sessionCookie,
      "oauth-state-first",
      firstPkce.verifier,
      firstPkce.challenge
    );
    expect(first.consentPage.status).toBe(200);
    const firstHtml = await first.consentPage.text();
    expect(firstHtml).toContain("Altare OAuth Integration Client");
    expect(firstHtml).toContain("mcp:read");
    expect(firstHtml).toContain("mcp:write");
    const approved = await approveConsent(sessionCookie, new Response(firstHtml, {
      status: first.consentPage.status,
      headers: first.consentPage.headers
    }));
    expect(approved.location.origin).toBe("https://client.test");
    expect(approved.location.pathname).toBe("/callback");
    expect(approved.location.searchParams.get("state")).toBe("oauth-state-first");
    const firstCode = approved.location.searchParams.get("code");
    expect(firstCode).toBeTruthy();

    const firstTokenResponse = await exchangeAuthorizationCode(firstCode!, firstPkce.verifier);
    expect(firstTokenResponse.status).toBe(200);
    const firstTokens = await firstTokenResponse.json() as {
      access_token: string;
      token_type: string;
      expires_in: number;
      scope: string;
      refresh_token?: string;
    };
    expect(firstTokens.access_token).toBeTruthy();
    expect(firstTokens.token_type.toLowerCase()).toBe("bearer");
    expect(firstTokens.expires_in).toBeGreaterThan(0);
    expect(firstTokens.scope).toContain("mcp:read");
    expect(firstTokens.scope).toContain("mcp:write");

    const valid = await authWorker.default.validateToken(MCP_RESOURCE, firstTokens.access_token);
    expect(valid?.props?.email).toBe(AUTHORIZED_EMAIL);
    expect(valid?.scope).toEqual(expect.arrayContaining(["mcp:read", "mcp:write"]));
    const invalidToken = await authWorker.default.validateToken(MCP_RESOURCE, "not-a-valid-access-token");
    expect(invalidToken).toBeNull();

    const connections = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/connections`, {
      headers: { cookie: sessionCookie }
    }));
    expect(connections.status).toBe(200);
    const connectionsHtml = await connections.text();
    expect(connectionsHtml).toContain("Altare OAuth Integration Client");
    const grantId = /name="grant_id" value="([^"]+)"/.exec(connectionsHtml)?.[1];
    expect(grantId).toBeTruthy();
    const revokeCsrf = csrfFrom(connectionsHtml);
    const revoke = await authWorker.default.fetch(new Request(
      `${AUTH_ORIGIN}/connections/revoke`,
      {
        method: "POST",
        redirect: "manual",
        headers: {
          origin: AUTH_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: sessionCookie,
          "content-type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({ csrf_token: revokeCsrf, grant_id: grantId! })
      }
    ));
    expect(revoke.status).toBe(303);
    expect(await authWorker.default.validateToken(MCP_RESOURCE, firstTokens.access_token)).toBeNull();

    // A remembered approval for the same browser, client, resource and scopes should skip the consent page.
    const secondPkce = await pkcePair();
    const second = await beginAuthorization(
      sessionCookie,
      "oauth-state-remembered",
      secondPkce.verifier,
      secondPkce.challenge,
      approved.rememberedCookies
    );
    expect(second.consentPage.status).toBe(302);
    const rememberedRedirect = new URL(second.consentPage.headers.get("location")!);
    expect(rememberedRedirect.searchParams.get("state")).toBe("oauth-state-remembered");
    const secondCode = rememberedRedirect.searchParams.get("code");
    expect(secondCode).toBeTruthy();

    const secondTokenResponse = await exchangeAuthorizationCode(secondCode!, secondPkce.verifier);
    expect(secondTokenResponse.status).toBe(200);
    const secondTokens = await secondTokenResponse.json() as { access_token: string };
    expect((await authWorker.default.validateToken(MCP_RESOURCE, secondTokens.access_token))?.props?.email)
      .toBe(AUTHORIZED_EMAIL);

    const standardRevoke = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: secondTokens.access_token,
        token_type_hint: "access_token",
        client_id: CLIENT_ID
      })
    }));
    expect([200, 204]).toContain(standardRevoke.status);
    expect(await authWorker.default.validateToken(MCP_RESOURCE, secondTokens.access_token)).toBeNull();
  });
  it("rejects replay of a consumed browser-bound consent handle when a fresh CSRF token is supplied", async () => {
    const sessionCookie = await createOwnerSession();
    const firstPkce = await pkcePair();
    const first = await beginAuthorization(
      sessionCookie,
      "oauth-state-consent-replay-first",
      firstPkce.verifier,
      firstPkce.challenge
    );
    expect(first.consentPage.status).toBe(200);
    const firstHtml = await first.consentPage.text();
    const firstHandle = /name="handle" value="([^"]+)"/.exec(firstHtml)?.[1];
    expect(firstHandle).toBeTruthy();
    const originalConsentCookies = cookiePairs(first.consentPage);
    const approved = await approveConsent(sessionCookie, new Response(firstHtml, {
      status: first.consentPage.status,
      headers: first.consentPage.headers
    }));
    expect(approved.response.status).toBe(302);

    const secondPkce = await pkcePair();
    const second = await beginAuthorization(
      sessionCookie,
      "oauth-state-consent-replay-second",
      secondPkce.verifier,
      secondPkce.challenge
    );
    expect(second.consentPage.status).toBe(200);
    const secondHtml = await second.consentPage.text();
    const freshCsrf = csrfFrom(secondHtml);

    let replayResponse: Response | undefined;
    let replayRejected = false;
    try {
      replayResponse = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/authorize`, {
        method: "POST",
        redirect: "manual",
        headers: {
          origin: AUTH_ORIGIN,
          "sec-fetch-site": "same-origin",
          cookie: cookieHeader([sessionCookie], originalConsentCookies),
          "content-type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams([
          ["csrf_token", freshCsrf],
          ["handle", firstHandle!],
          ["decision", "allow"],
          ["scope", "mcp:read"],
          ["scope", "mcp:write"]
        ])
      }));
    } catch {
      replayRejected = true;
    }
    expect(replayRejected || (replayResponse !== undefined && replayResponse.status !== 302)).toBe(true);

    const connections = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/connections`, {
      headers: { cookie: sessionCookie }
    }));
    const connectionsHtml = await connections.text();
    expect((connectionsHtml.match(/name="grant_id"/g) ?? []).length).toBe(1);
  });


  it("enforces the provider's 10-minute consent transaction TTL and rejects an expired handle", async () => {
    const sessionCookie = await createOwnerSession();
    const pkce = await pkcePair();
    const authorization = await beginAuthorization(
      sessionCookie,
      "consent-expiry-state",
      pkce.verifier,
      pkce.challenge
    );
    expect(authorization.consentPage.status).toBe(200);

    const consentHtml = await authorization.consentPage.text();
    const handle = /name="handle" value="([^"]+)"/.exec(consentHtml)?.[1];
    expect(handle).toBeTruthy();
    const csrf = csrfFrom(consentHtml);
    const consentCookies = cookiePairs(authorization.consentPage);
    const transactionKey = `transaction:${await sha256Hex(handle!)}`;
    const listed = await authEnv.OAUTH_KV.list({ prefix: "transaction:" });
    const transaction = listed.keys.find(key => key.name === transactionKey);
    expect(transaction).toBeDefined();
    expect(transactionKey).not.toContain(handle!);

    const nowSeconds = Math.floor(Date.now() / 1000);
    expect(transaction?.expiration).toBeGreaterThanOrEqual(nowSeconds + 590);
    expect(transaction?.expiration).toBeLessThanOrEqual(nowSeconds + 610);

    // Simulate KV's automatic TTL expiry without sleeping for ten minutes.
    await authEnv.OAUTH_KV.delete(transactionKey);
    const response = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: {
        origin: AUTH_ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: cookieHeader([sessionCookie], consentCookies),
        "content-type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams([
        ["csrf_token", csrf],
        ["handle", handle!],
        ["decision", "allow"],
        ["scope", "mcp:read"],
        ["scope", "mcp:write"]
      ])
    }));
    expect(response.status).toBe(400);
    expect(await response.text()).toContain("expired or was already used");
  });

  it("persists OAuth grant and token records across independent Worker isolates and observes revocation", async () => {
    const sessionCookie = await createOwnerSession();
    const pkce = await pkcePair();
    const authorization = await beginAuthorization(
      sessionCookie,
      "kv-isolate-durability-state",
      pkce.verifier,
      pkce.challenge
    );
    expect(authorization.consentPage.status).toBe(200);

    const consentHtml = await authorization.consentPage.text();
    const approved = await approveConsent(sessionCookie, new Response(consentHtml, {
      status: authorization.consentPage.status,
      headers: authorization.consentPage.headers
    }));
    const code = approved.location.searchParams.get("code");
    expect(code).toBeTruthy();

    const tokenResponse = await exchangeAuthorizationCode(code!, pkce.verifier);
    expect(tokenResponse.status).toBe(200);
    const tokens = await tokenResponse.json() as { access_token: string };
    expect((await authWorker.default.validateToken(MCP_RESOURCE, tokens.access_token))?.props?.email)
      .toBe(AUTHORIZED_EMAIL);

    const connections = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/connections`, {
      headers: { cookie: sessionCookie }
    }));
    expect(connections.status).toBe(200);
    const connectionsHtml = await connections.text();
    const grantId = /name="grant_id" value="([^"]+)"/.exec(connectionsHtml)?.[1];
    expect(grantId).toBeTruthy();
    const revokeCsrf = csrfFrom(connectionsHtml);

    // This is a separate Workerd Worker isolate, not the Auth Worker's module cache.
    // It shares only the local OAUTH_KV namespace and can read provider-managed records.
    const probe = authEnv.AUTH_KV_PROBE_TEST;
    const snapshot = await probe.fetch(new Request("https://kv-probe.test/"));
    expect(snapshot.status).toBe(200);
    const stored = await snapshot.json() as { grants: string[]; tokens: string[] };
    expect(stored.grants.some(key => key.includes(grantId!))).toBe(true);
    expect(stored.tokens.some(key => key.includes(grantId!))).toBe(true);

    const revoke = await authWorker.default.fetch(new Request(`${AUTH_ORIGIN}/connections/revoke`, {
      method: "POST",
      redirect: "manual",
      headers: {
        origin: AUTH_ORIGIN,
        "sec-fetch-site": "same-origin",
        cookie: sessionCookie,
        "content-type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({ csrf_token: revokeCsrf, grant_id: grantId! })
    }));
    expect(revoke.status).toBe(303);

    const afterRevoke = await probe.fetch(new Request("https://kv-probe.test/"));
    const remaining = await afterRevoke.json() as { grants: string[]; tokens: string[] };
    expect(remaining.grants.some(key => key.includes(grantId!))).toBe(false);
    expect(remaining.tokens.some(key => key.includes(grantId!))).toBe(false);
  });

  it("validates an OAuth access token through a real local Auth Worker Service Binding before MCP forwarding", async () => {
    const sessionCookie = await createOwnerSession();
    const pkce = await pkcePair();
    const authorization = await beginAuthorization(
      sessionCookie,
      "service-binding-e2e-state",
      pkce.verifier,
      pkce.challenge
    );
    expect(authorization.consentPage.status).toBe(200);

    const consentHtml = await authorization.consentPage.text();
    const approved = await approveConsent(sessionCookie, new Response(consentHtml, {
      status: authorization.consentPage.status,
      headers: authorization.consentPage.headers
    }));
    const code = approved.location.searchParams.get("code");
    expect(code).toBeTruthy();

    const tokenResponse = await exchangeAuthorizationCode(code!, pkce.verifier);
    expect(tokenResponse.status).toBe(200);
    const tokens = await tokenResponse.json() as { access_token: string; scope: string };

    const upstreamFetch = vi.mocked(globalThis.fetch);
    upstreamFetch.mockClear();
    upstreamFetch.mockResolvedValue(new Response("service-binding-upstream-accepted", { status: 202 }));

    const resourceServer = await import("../resource-server/src/index");
    type AuthServiceBinding = {
      validateToken(resource: string, token: string): Promise<{
        props?: { userId?: string; email?: string };
        scope?: string[];
        audience?: string;
      } | null>;
    };
    type ResourceWorker = {
      fetch(request: Request, env: {
        AUTH_SERVER: AuthServiceBinding;
        MCP_ORIGIN: string;
        CF_ACCESS_CLIENT_ID: string;
        CF_ACCESS_CLIENT_SECRET: string;
      }, ctx: ExecutionContext): Promise<Response>;
    };
    const resourceWorker = resourceServer.default as unknown as ResourceWorker;
    const authService = (authEnv as OAuthTestEnv & {
      AUTH_SERVER_TEST: AuthServiceBinding;
    }).AUTH_SERVER_TEST;

    const response = await resourceWorker.fetch(
      new Request(MCP_RESOURCE, {
        method: "GET",
        headers: { authorization: `Bearer ${tokens.access_token}` }
      }),
      {
        AUTH_SERVER: authService,
        MCP_ORIGIN: "https://mcp-upstream.test",
        CF_ACCESS_CLIENT_ID: "local-service-binding-test-id",
        CF_ACCESS_CLIENT_SECRET: "local-service-binding-test-secret"
      },
      {
        waitUntil: () => undefined,
        passThroughOnException: () => undefined
      } as unknown as ExecutionContext
    );

    expect(response.status).toBe(202);
    expect(await response.text()).toBe("service-binding-upstream-accepted");
    expect(tokens.scope).toContain("mcp:read");
    expect(upstreamFetch).toHaveBeenCalledTimes(1);

    const [upstreamInput, upstreamInit] = upstreamFetch.mock.calls[0] as unknown as [URL, RequestInit];
    expect(upstreamInput.toString()).toBe("https://mcp-upstream.test/mcp");
    const forwardedHeaders = new Headers(upstreamInit.headers);
    expect(forwardedHeaders.get("authorization")).toBeNull();
    expect(forwardedHeaders.get("CF-Access-Client-Id")).toBe("local-service-binding-test-id");
    expect(forwardedHeaders.get("CF-Access-Client-Secret")).toBe("local-service-binding-test-secret");
  });

});
