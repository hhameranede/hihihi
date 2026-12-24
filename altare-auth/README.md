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

- Workerd/D1 integration tests cover single-use CSRF replay, non-allowlisted registration rejection, concurrent signup IP/email rate limits, concurrent verification-token consumption, and login/session/logout invalidation (5/5 passing on exact-code CI).
- Add Workerd coverage for session expiry, OAuth consent handles, remembered-consent cookies, KV grant persistence, standard token revocation, and `/connections` grant revocation.
- Review scopes against each MCP tool's read/write impact; implement per-tool mapping because MCP tool calls use POST for both reads and writes.
- Review Resend delivery-failure/retry handling; add password reset, email resend, account deletion, session management, and security event audit.
- The `oauth_consents` table remains in `migrations/0001_auth.sql` but is unused by the provider-managed grant flow. Decide whether to retain or remove it before applying the initial migration.
- Set a dedicated sender domain and confirm Resend domain ownership.
- Perform independent security review before production use.

## Status

**Source-only; not deployed.** Exact-code GitHub Actions run [#51583720879](https://github.com/hhameranede/hihihi/actions/runs/51583720879) passed on `8517768ab28489181093011f6c4cb779d7874b5a`: dependency install PASS, TypeScript PASS, Workerd/D1 integration 5/5 PASS, and `npm audit` 0 vulnerabilities. Integration testing exposed a Workerd immutable-redirect-headers bug in login; fixed by constructing mutable redirect headers before setting the session cookie. The tests use local Miniflare/Workerd D1 and do not touch remote databases. PR #7 remains Draft/Open/Unmerged. No staging/Production deployment, D1 migration/write, secrets, DNS, Cloudflare resources, Access policy, Portal, VPS, or permissions were changed.
