import resourceServer from "../resource-server/src/index";
import { afterEach, describe, expect, it, vi } from "vitest";

type Validation = {
  props: { userId: string; email: string };
  audience: string;
  scope: string[];
  userId?: string;
  clientId?: string;
};

type ResourceEnv = {
  AUTH_SERVER: {
    validateToken(resource: string, token: string): Promise<Validation | null>;
  };
  MCP_ORIGIN: string;
  CF_ACCESS_CLIENT_ID: string;
  CF_ACCESS_CLIENT_SECRET: string;
};

type ResourceWorker = {
  fetch(request: Request, env: ResourceEnv, ctx: ExecutionContext): Promise<Response>;
};

const worker = resourceServer as unknown as ResourceWorker;
const RESOURCE_ORIGIN = "https://altare-mcp-resource-staging.example.workers.dev";
const RESOURCE_URL = `${RESOURCE_ORIGIN}/mcp`;
const RESOURCE_METADATA_URL = `${RESOURCE_ORIGIN}/.well-known/oauth-protected-resource/mcp`;
const AUTH_ISSUER = "https://altare-auth-staging.example.workers.dev";
const UPSTREAM_ORIGIN = "https://mcp-upstream.test";
const executionContext = {
  waitUntil: () => undefined,
  passThroughOnException: () => undefined
} as unknown as ExecutionContext;

function resourceEnv(validateToken: ResourceEnv["AUTH_SERVER"]["validateToken"]): ResourceEnv {
  return {
    AUTH_SERVER: { validateToken },
    MCP_ORIGIN: UPSTREAM_ORIGIN,
    CF_ACCESS_CLIENT_ID: "staging-test-access-id",
    CF_ACCESS_CLIENT_SECRET: "staging-test-access-secret"
  };
}

describe("Altare MCP Resource Server Workerd integration", () => {
  afterEach(() => vi.restoreAllMocks());

  it("publishes RFC 9728 metadata, challenges anonymous requests, enforces audience/scopes, and forwards only authorized calls", async () => {
    const validateToken = vi.fn(async (_resource: string, token: string): Promise<Validation | null> => {
      if (token === "invalid") return null;
      return {
        props: { userId: "owner-user-id", email: "sameranede@gmail.com" },
        audience: token === "wrong-audience" ? "https://wrong-resource.test/mcp" : RESOURCE_URL,
        scope: token === "read-only" ? ["mcp:read"] : ["mcp:read", "mcp:write"]
      };
    });
    const env = resourceEnv(validateToken);

    const metadataResponse = await worker.fetch(
      new Request(RESOURCE_METADATA_URL),
      env,
      executionContext
    );
    expect(metadataResponse.status).toBe(200);
    expect(await metadataResponse.json()).toMatchObject({
      resource: RESOURCE_URL,
      authorization_servers: [AUTH_ISSUER]
    });

    const anonymous = await worker.fetch(
      new Request(RESOURCE_URL),
      env,
      executionContext
    );
    expect(anonymous.status).toBe(401);
    expect(anonymous.headers.get("www-authenticate")).toContain(RESOURCE_METADATA_URL);

    const invalid = await worker.fetch(
      new Request(RESOURCE_URL, { headers: { authorization: "Bearer invalid" } }),
      env,
      executionContext
    );
    expect(invalid.status).toBe(401);

    const wrongAudience = await worker.fetch(
      new Request(RESOURCE_URL, { headers: { authorization: "Bearer wrong-audience" } }),
      env,
      executionContext
    );
    expect(wrongAudience.status).toBe(401);

    const upstreamFetch = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("upstream-accepted", { status: 202 })
    );

    const readOnlyWrite = await worker.fetch(new Request(RESOURCE_URL, {
      method: "POST",
      headers: {
        authorization: "Bearer read-only",
        "content-type": "application/json"
      },
      body: JSON.stringify({ method: "tools/call" })
    }), env, executionContext);
    expect(readOnlyWrite.status).toBe(403);
    expect(readOnlyWrite.headers.get("www-authenticate")).toContain("insufficient_scope");
    expect(upstreamFetch).not.toHaveBeenCalled();

    const allowedWrite = await worker.fetch(new Request(`${RESOURCE_URL}?transport=streamable-http`, {
      method: "POST",
      headers: {
        authorization: "Bearer read-write",
        "content-type": "application/json"
      },
      body: JSON.stringify({ method: "tools/call" })
    }), env, executionContext);
    expect(allowedWrite.status).toBe(202);
    expect(await allowedWrite.text()).toBe("upstream-accepted");
    expect(validateToken).toHaveBeenCalledWith(RESOURCE_URL, "read-write");

    const [upstreamUrl, init] = upstreamFetch.mock.calls[0] as unknown as [URL, RequestInit];
    expect(upstreamUrl.toString()).toBe(`${UPSTREAM_ORIGIN}/mcp?transport=streamable-http`);
    const forwardedHeaders = new Headers(init.headers);
    expect(forwardedHeaders.get("authorization")).toBeNull();
    expect(forwardedHeaders.get("CF-Access-Client-Id")).toBe("staging-test-access-id");
    expect(forwardedHeaders.get("CF-Access-Client-Secret")).toBe("staging-test-access-secret");
  });
});
