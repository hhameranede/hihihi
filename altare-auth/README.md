# Altare MCP — Email/Password + OAuth 2.1 authorization (staging scaffold)

This is an isolated implementation area. It does **not** replace the current Altare MCP Portal, proxy, VPS tunnel, Access service-token policy, or any Production Worker.

## What is included

- Email/password account creation with email verification through Resend.
- **Single-account allowlist:** only `sameranede@gmail.com` may register, sign in, hold an active session, or complete OAuth authorization. The policy is enforced in the Auth Worker, not only in the HTML form; non-allowlisted sessions are rejected.
- Password hashing with PBKDF2-SHA-256 (310,000 iterations) and per-user random salts.
- Hashed, opaque session identifiers in D1; Secure/HttpOnly/SameSite=Lax cookies.
- Purpose-bound, single-use 15-minute CSRF tokens on signup, login, logout, and OAuth consent; state-changing forms require an exact same-origin `Origin` header.
- D1-backed IP and email rate limits: signup 5/IP/hour and 3/email/hour; login 20/IP/15 minutes and 10/email/15 minutes.
- Conditional atomic verification-token claiming inside a D1 batch; concurrent attempts cannot both claim the same token.
- Single-use, hashed email-verification tokens with a 24-hour expiry.
- OAuth 2.1 authorization using Cloudflare's `@cloudflare/workers-oauth-provider`.
- Authorization Code + PKCE, resource indication, client metadata validation, token/revocation/discovery endpoints supplied by the OAuth library.
- Provider-managed OAuth consent handles bound to the initiating browser, plus optional 30-day remembered consent when `CONSENT_SECRET` is provisioned; `mcp:read` and `mcp:write` scopes.
- OAuth grants and token lifecycle stored by the provider in `OAUTH_KV`; the standard revocation endpoint is provider-managed, and `/connections` lists the signed-in user's grants with a CSRF-protected revoke action.

## Important architecture boundary

An authorization server alone does not protect the MCP endpoint. This branch now includes a separate `resource-server/` Worker using `OAuthResourceServer`; it validates tokens through the Auth Worker Service Binding, applies a conservative `mcp:write` requirement to non-GET/HEAD requests, then forwards to the existing MCP origin using Cloudflare Access service-token headers. It does not change the live proxy. The staging resource URL and issuer are placeholders and must be changed to the exact deployed Worker URLs. Tool-level read/write mapping remains necessary because MCP tool calls use POST for both reads and writes.

## Single-account access policy

The initial deployment is intentionally owner-only. `altare-auth/src/policy.ts` is the single source of truth for the permitted email. Keep the exact address in sync with the account owner; do not add self-service invitations or additional users without a separately reviewed policy change. The Auth Worker checks the policy during registration, login, session resolution, and therefore before OAuth authorization. No production account migration or deployment is part of this branch.

## Staging setup (not performed)

1. Create a dedicated staging D1 database and KV namespace. Never reuse Production resources.
2. Set the D1 and KV IDs in `wrangler.jsonc`; apply `migrations/0001_auth.sql` and `migrations/0002_csrf_and_rate_limits.sql` in order.
3. Add the Worker secret `RESEND_API_KEY` using a dedicated Resend key with sending-only scope. Optionally add `CONSENT_SECRET` (at least 32 random characters) to enable browser-bound remembered consent.
4. Configure `RESEND_FROM` to a sender on a verified domain owned for Altare. The current placeholder is intentionally non-sendable.
5. Set `OAUTH_ISSUER` to the final HTTPS staging origin and `MCP_RESOURCE` to the exact MCP resource URI.
6. Install dependencies, run typecheck/tests, and deploy only to an isolated staging Worker after explicit approval.
7. Set `RESOURCE_URL` and `AUTH_ISSUER` in `resource-server/wrangler.jsonc` to the exact HTTPS Worker URLs; ensure these match the auth Worker `MCP_RESOURCE` and `OAUTH_ISSUER` values byte-for-byte. Bind `AUTH_SERVER` to `altare-auth-staging` and set `CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET` as resource Worker secrets using a dedicated staging Access service token. Do not reuse or remove the existing Production token/policy.

## Security review items before any deployment

- Review CSRF token lifecycle, expiry, and D1 storage behavior in Workerd integration tests.
- Review rate-limit behavior under concurrent load; add abuse controls, password reset, email resend, account deletion, session management, and security event audit. Expired CSRF/rate-limit records are currently cleaned during form-token issuance and auth attempts.
- Add Workerd integration coverage for provider consent handles, remembered-consent cookies, KV grant persistence, standard token revocation, and `/connections` grant revocation. Review scopes against each MCP tool's read/write impact.
- Verify the conditional verification-token claim under concurrent Workerd/D1 requests.
- Add unit and workerd end-to-end tests for registration, verification, session expiry, OAuth discovery, PKCE, consent, token validation, revocation, and cross-resource rejection.
- Set a dedicated sender domain and confirm Resend domain ownership.
- Perform independent security review before production use.

## Status

**Source scaffold with partial hardening — exact-code CI run [#51582117571](https://github.com/hhameranede/hihihi/actions/runs/51582117571) passed on `47aa735fda6c7ec36ea1c1aeb608ceda79d54f30`: TypeScript PASS, 15 unit tests PASS, and `npm audit` found 0 vulnerabilities after upgrading Vitest to 5.1.2.** CSRF, strict request-origin checks, signup/login rate limits, atomic verification-token claims, provider-bound OAuth consent, and grant revocation UI are implemented in source. Workerd/D1 integration and concurrency tests remain required. The latest PR head is an empty follow-up commit with no source changes. The resource-server adapter is not connected to a deployed staging Auth Worker or MCP origin. No migrations have been applied and no secrets, DNS, Cloudflare resources, Access policy, or Production state are changed by this branch.
