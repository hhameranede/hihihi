import { OAuthResourceServer } from "@cloudflare/workers-oauth-provider";

interface AuthServerBinding {
  validateToken(resource: string, token: string): Promise<unknown>;
}
interface Env {
  AUTH_SERVER: AuthServerBinding;
  MCP_ORIGIN: string;
  CF_ACCESS_CLIENT_ID: string;
  CF_ACCESS_CLIENT_SECRET: string;
}

const RESOURCE = "https://altare-mcp-staging.example.workers.dev/mcp";
const AUTH_ISSUER = "https://altare-auth-staging.example.workers.dev";

const resourceServer = new OAuthResourceServer<Env, { userId: string; email?: string }>({
  resourceMetadata: {
    resource: RESOURCE,
    authorization_servers: [AUTH_ISSUER],
    resource_name: "Altare MCP (Staging)"
  },
  requiredScopes: ["mcp:read"],
  validateToken: (env) => env.AUTH_SERVER.validateToken,
  handler: {
    async fetch(request, env, ctx) {
      const required = request.method === "GET" || request.method === "HEAD"
        ? ["mcp:read"]
        : ["mcp:read", "mcp:write"];
      if (!required.every((scope) => ctx.auth.scope.includes(scope))) {
        return new Response(JSON.stringify({
          error: "insufficient_scope",
          required_scopes: required
        }), {
          status: 403,
          headers: {
            "content-type": "application/json",
            "cache-control": "no-store",
            "www-authenticate": `Bearer error="insufficient_scope", scope="${required.join(" ")}"`
          }
        });
      }

      const origin = new URL(env.MCP_ORIGIN);
      if (origin.protocol !== "https:") {
        return Response.json({ error: "invalid_upstream_configuration" }, { status: 500 });
      }
      const upstream = new URL("/mcp", origin);
      upstream.search = new URL(request.url).search;

      const headers = new Headers(request.headers);
      headers.delete("authorization");
      headers.set("CF-Access-Client-Id", env.CF_ACCESS_CLIENT_ID);
      headers.set("CF-Access-Client-Secret", env.CF_ACCESS_CLIENT_SECRET);
      headers.delete("host");

      const upstreamResponse = await fetch(upstream, {
        method: request.method,
        headers,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "manual"
      });

      const responseHeaders = new Headers(upstreamResponse.headers);
      responseHeaders.set("cache-control", "no-store");
      responseHeaders.delete("set-cookie");
      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        statusText: upstreamResponse.statusText,
        headers: responseHeaders
      });
    }
  }
});

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext) {
    return resourceServer.fetch(request, env, ctx);
  }
};
