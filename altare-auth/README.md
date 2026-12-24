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

- Workerd/D1 integration tests cover single-use CSRF replay, non-allowlisted registration rejection, concurrent signup IP/email rate limits, concurrent verification-token consumption, and login/session/logout invalidation.
- OAuth Workerd integration tests cover authorization-server discovery, CIMD client metadata, Authorization Code + PKCE S256, consent approval, remembered consent, access-token validation, registered-resource enforcement, provider KV grant listing, `/connections` grant revocation, and standard RFC 7009 revocation.
- Resource Server Workerd integration tests cover RFC 9728 protected-resource metadata, anonymous and invalid-token challenges, audience mismatch rejection, conservative write-scope enforcement, and forwarding with the Authorization header removed and dedicated Access service-token headers applied. The upstream fetch is mocked; no real MCP upstream is contacted.
- Remaining tests: session expiry, consent-handle replay/expiry, grant durability across isolate restart, and a real local Service Binding integration between the Auth Worker and Resource Server.
- Review scopes against each MCP tool's read/write impact; implement per-tool mapping because MCP tool calls use POST for both reads and writes.
- Review Resend delivery-failure/retry handling; add password reset, email resend, account deletion, session management, and security event audit.
- The `oauth_consents` table remains in `migrations/0001_auth.sql` but is unused by the provider-managed grant flow. Decide whether to retain or remove it before applying the initial migration.
- Set a dedicated sender domain and confirm Resend domain ownership.
- Perform independent security review before production use.

## Status

**Source-only; not deployed.** Exact latest PR-head GitHub Actions run [#51585555688](https://github.com/hhameranede/hihihi/actions/runs/51585555688) passed on `1528f2000ad6de3e87fc3d267002d72fb3febdf8`: dependency installation PASS, TypeScript PASS, Workerd integration **8/8 tests PASS across 3 files**, and `npm audit` 0 vulnerabilities. The same source-code tests first passed on [#51585394702](https://github.com/hhameranede/hihihi/actions/runs/51585394702) at `e25ddc16dc2ed152439c7f06e54fe1c706f217be`; the latest head adds documentation only. The suite covers local D1/Workerd Auth, OAuth discovery + CIMD + PKCE + consent + remembered consent + token/grant revocation, and the Resource Server challenge/audience/scope/forwarding path using a mocked validator and mocked upstream. No remote D1/KV, staging Worker, or real MCP upstream was contacted. Earlier integration tests exposed and fixed an immutable login redirect-header bug and a missing client display name in stored OAuth grant metadata. PR #7 remains Draft/Open/Unmerged. No staging/Production deployment, D1 migration/write, secrets, DNS, Cloudflare resources, Access policy, Portal, VPS, or permissions were changed.
