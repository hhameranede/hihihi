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

- Workerd/D1 integration tests cover single-use CSRF replay, non-allowlisted registration rejection, concurrent signup IP/email rate limits, concurrent verification-token consumption, login/session/logout invalidation, and expired-session denial.
- OAuth Workerd integration tests cover authorization-server discovery, CIMD client metadata, Authorization Code + PKCE S256, consent approval, remembered consent, consumed-consent-handle replay rejection, access-token validation, registered-resource enforcement, provider KV grant listing, `/connections` grant revocation, and standard RFC 7009 revocation.
- Resource Server Workerd integration tests cover RFC 9728 protected-resource metadata, anonymous and invalid-token challenges, audience mismatch rejection, conservative write-scope enforcement, and forwarding with the Authorization header removed and dedicated Access service-token headers applied. The upstream fetch is mocked; no real MCP upstream is contacted.
- OAuth Workerd tests verify the provider's consent transaction is stored under the SHA-256 handle key with its documented 600-second KV expiry; they simulate the post-expiry missing-record state and assert the stale handle receives a controlled HTTP 400. They also verify provider-managed grant and token records are visible from a separate local Workerd Worker isolate sharing the KV namespace, and disappear after owner-scoped `revokeGrant`.
- A separate Workerd integration test sends an OAuth access token through the Resource Server implementation; its `validateToken` call crosses the Auth Worker's local Service Binding RPC before forwarding to a mocked MCP upstream. This is local binding acceptance, not a deployed two-Worker staging handshake.
- Remaining release gates: identify the authoritative Altare MCP server repository/tool catalogue before per-tool MCP read/write mapping (the `hihihi` repository contains no MCP tool definitions); deployed staging handshake between separate Auth and Resource Server Workers; Resend delivery-failure/retry review; independent security review; and a decision on the unused `oauth_consents` table before applying the initial migration. Until the source is identified, the Resource Server keeps its conservative `mcp:write` requirement for POST requests.
- Review Resend delivery-failure/retry handling; add password reset, email resend, account deletion, session management, and security event audit.
- The `oauth_consents` table remains in `migrations/0001_auth.sql` but is unused by the provider-managed grant flow. Decide whether to retain or remove it before applying the initial migration.
- Set a dedicated sender domain and confirm Resend domain ownership.
- Perform independent security review before production use.

## Status

**Source-only; not deployed.** Exact PR-head GitHub Actions run [#51588539473](https://github.com/hhameranede/hihihi/actions/runs/51588539473) passed on `288db7533b1308f24717c3bd1f4349add731f48f`: dependency installation PASS, TypeScript PASS, Workerd integration **13/13 tests PASS across 3 files**, and `npm audit` reported no vulnerabilities. Coverage includes local D1/Workerd Auth, OAuth discovery/CIMD/PKCE/consent/replay/expiry/grant revocation, 600-second consent TTL metadata and expired-handle rejection, provider grant/token KV visibility from an independent Worker isolate, Resource Server Service Binding validation, and mocked-upstream forwarding. No remote D1/KV, staging Worker, or real MCP upstream was contacted. Expired consent now returns a controlled HTTP 400 instead of an unhandled authorization exception. PR #9 remains Draft/Open/Unmerged; PRs #5–#8 remain Draft/Open/Unmerged. No staging/Production deployment, D1 migration/write, secrets, DNS, Cloudflare resources, Access policy, Portal, VPS, or permissions were changed.
