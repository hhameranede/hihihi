# Altare MCP — Email/Password + OAuth 2.1 authorization (staging scaffold)

This is an isolated implementation area. It does **not** replace the current Altare MCP Portal, proxy, VPS tunnel, Access service-token policy, or any Production Worker.

## What is included

- Email/password account creation with email verification through Resend.
- Password hashing with PBKDF2-SHA-256 (310,000 iterations) and per-user random salts.
- Hashed, opaque session identifiers in D1; Secure/HttpOnly/SameSite=Lax cookies.
- Single-use, hashed email-verification tokens with a 24-hour expiry.
- OAuth 2.1 authorization using Cloudflare's `@cloudflare/workers-oauth-provider`.
- Authorization Code + PKCE, resource indication, client metadata validation, token/revocation/discovery endpoints supplied by the OAuth library.
- User consent before issuing a token; `mcp:read` and `mcp:write` scopes.

## Important architecture boundary

An authorization server alone does not protect the MCP endpoint. The MCP resource server must also use `OAuthResourceServer` and validate each bearer token through the auth Worker Service Binding. The current Altare proxy still uses its existing Portal/Access bearer path. This branch deliberately does not change that live path. A separate reviewed integration is required before OAuth tokens can authenticate against the actual MCP endpoint.

## Staging setup (not performed)

1. Create a dedicated staging D1 database and KV namespace. Never reuse Production resources.
2. Set the D1 and KV IDs in `wrangler.jsonc`; apply `migrations/0001_auth.sql`.
3. Add the Worker secret `RESEND_API_KEY` using a dedicated Resend key with sending-only scope.
4. Configure `RESEND_FROM` to a sender on a verified domain owned for Altare. The current placeholder is intentionally non-sendable.
5. Set `OAUTH_ISSUER` to the final HTTPS staging origin and `MCP_RESOURCE` to the exact MCP resource URI.
6. Install dependencies, run typecheck/tests, and deploy only to an isolated staging Worker after explicit approval.
7. Configure the MCP resource Worker to validate tokens using the Auth Worker Service Binding. Do not remove the existing Access service-token protection during migration.

## Security review items before any deployment

- Add CSRF protection (synchronizer token) to signup, login, logout, and consent forms.
- Add login/signup rate limiting, abuse controls, password reset, email resend, account deletion, session management, and security event audit.
- Add durable OAuth consent persistence/revocation UX and review scopes against each MCP tool's read/write impact.
- Review D1 batch atomicity and concurrent verification-token consumption.
- Add unit and workerd end-to-end tests for registration, verification, session expiry, OAuth discovery, PKCE, consent, token validation, revocation, and cross-resource rejection.
- Set a dedicated sender domain and confirm Resend domain ownership.
- Perform independent security review before production use.

## Status

**Source scaffold only — not typechecked, tested, deployed, or connected to the MCP resource server.** No secrets, DNS, Cloudflare resources, Access policy, or Production state are changed by this branch.
