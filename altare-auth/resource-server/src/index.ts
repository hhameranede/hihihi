import {
  OAuthResourceServer,
  insufficientScope,
  type AuthorizationServerBinding
} from "@cloudflare/workers-oauth-provider";

interface AuthProps {
  userId: string;
  email: string;
}
interface Env {
  AUTH_SERVER: AuthorizationServerBinding<AuthProps>;
  MCP_ORIGIN: string;
  CF_ACCESS_CLIENT_ID: string;
  CF_ACCESS_CLIENT_SECRET: string;
}

const RESOURCE = "https://altare-mcp-staging.example.workers.dev/mcp";
const AUTH_ISSUER = "https://altare-auth-staging.example.workers.dev";

export default new OAuthResourceServer<Env, AuthProps>({
  resourceMetadata: {
    resource: RESOURCE,
    authorization_servers: [AUTH_ISSUER],
    resource_name: "Altare MCP (Staging)"
  },
  requiredScopes: ["mcp:read"],
  validateToken: (env) => env.AUTH_SERVER.validateToken,
  handler: {
    async fetch(request, env, ctx) {
      // Until the upstream tool catalogue is mapped to read/write policy,
      // use the conservative rule: every non-GET/HEAD MCP operation needs write.
      const required = ["GET", "HEAD"].includes(request.method)
        ? ["mcp:read"]
        : ["mcp:read", "mcp:write"];
      if (!required.every((scope) => ctx.auth.scope.includes(scope))) {
        return insufficientScope(ctx.auth, required);
      }

      let origin: URL;
      try {
        origin = new URL(env.MCP_ORIGIN);
      } catch {
        return Response.json({ error: "invalid_upstream_configuration" }, { status: 500 });
      }
      if (origin.protocol !== "https:" || origin.username || origin.password) {
        return Response.json({ error: "invalid_upstream_configuration" }, { status: 500 });
      }

      const upstream = new URL("/mcp", origin);
      upstream.search = new URL(request.url).search;
      const headers = new Headers(request.headers);
      headers.delete("authorization");
      headers.delete("host");
      headers.set("CF-Access-Client-Id", env.CF_ACCESS_CLIENT_ID);
      headers.set("CF-Access-Client-Secret", env.CF_ACCESS_CLIENT_SECRET);

      const response = await fetch(upstream, {
        method: request.method,
        headers,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "manual"
      });
      const responseHeaders = new Headers(response.headers);
      responseHeaders.set("cache-control", "no-store");
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders
      });
    }
  }
});
