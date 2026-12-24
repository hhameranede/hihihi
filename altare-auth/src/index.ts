import { AuthorizationError, OAuthAuthorizationServer, type AuthRequest } from "@cloudflare/workers-oauth-provider";
import { WorkerEntrypoint } from "cloudflare:workers";
import { isAllowedMcpEmail } from "./policy";
import { isTrustedFormOrigin } from "./security";

interface Env {
  AUTH_DB: D1Database;
  OAUTH_KV: KVNamespace;
  OAUTH_ISSUER: string;
  MCP_RESOURCE: string;
  RESEND_API_KEY: string;
  RESEND_FROM: string;
  CONSENT_SECRET?: string;
}

const SCOPES = ["mcp:read", "mcp:write"];
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 14;
const VERIFY_TTL_SECONDS = 60 * 60 * 24;
const encoder = new TextEncoder();

const oauthServer = (env: Env) => new OAuthAuthorizationServer<Env>({
  issuer: env.OAUTH_ISSUER,
  resources: [env.MCP_RESOURCE],
  scopesSupported: SCOPES,
  clientIdMetadataDocumentEnabled: true
});

function json(data: unknown, status = 200) {
  return Response.json(data, { status, headers: { "cache-control": "no-store" } });
}
function html(body: string, status = 200) {
  return new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" } });
}
function escapeHtml(value: string) {
  return value.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}
function randomToken(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...data)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function passwordHash(password: string, salt: string) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: encoder.encode(salt), iterations: 310000, hash: "SHA-256" }, material, 256);
  return [...new Uint8Array(bits)].map(x => x.toString(16).padStart(2, "0")).join("");
}
function cookie(request: Request, name: string) {
  const raw = request.headers.get("cookie") ?? "";
  const item = raw.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}
function setSessionCookie(token: string) {
  return `altare_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL_SECONDS}`;
}
function clearSessionCookie() {
  return "altare_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
}
async function currentUser(request: Request, env: Env) {
  const token = cookie(request, "altare_session");
  if (!token) return null;
  const row = await env.AUTH_DB.prepare(
    "SELECT u.id, u.email, u.email_verified_at FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.id_hash=? AND s.expires_at>?"
  ).bind(await sha256(token), new Date().toISOString()).first<{id:string;email:string;email_verified_at:string|null}>();
  return row?.email_verified_at && isAllowedMcpEmail(row.email) ? row : null;
}
async function sendVerification(env: Env, email: string, token: string) {
  const verifyUrl = `${env.OAUTH_ISSUER}/verify?token=${encodeURIComponent(token)}`;
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({
      from: env.RESEND_FROM,
      to: [email],
      subject: "Verify your Altare account",
      html: `<p>Verify your email to activate your Altare account.</p><p><a href="${verifyUrl}">Verify email</a></p><p>This link expires in 24 hours. If you did not create this account, ignore this message.</p>`,
      text: `Verify your Altare account: ${verifyUrl}\nThis link expires in 24 hours.`
    })
  });
  if (!response.ok) throw new Error("Email provider rejected verification message");
}
function page(title: string, content: string) {
  return html(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)}</title><style>body{font:16px system-ui;max-width:440px;margin:8vh auto;padding:24px;color:#172033}input,button{box-sizing:border-box;width:100%;padding:12px;margin:8px 0}button{cursor:pointer}</style><h1>${escapeHtml(title)}</h1>${content}</html>`);
}
function formError(message: string) { return page("Altare account", `<p>${escapeHtml(message)}</p><p><a href="/signup">Create account</a> · <a href="/login">Sign in</a></p>`); }
function validEmail(email: string) { return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
function sameOrigin(request: Request) {
  return isTrustedFormOrigin(
    request.url,
    request.headers.get("origin"),
    request.headers.get("sec-fetch-site")
  );
}
async function issueCsrfToken(env: Env, purpose: string) {
  const token = randomToken();
  const now = Date.now();
  await env.AUTH_DB.prepare("DELETE FROM csrf_tokens WHERE expires_at<=?").bind(now).run();
  await env.AUTH_DB.prepare("INSERT INTO csrf_tokens(token_hash,purpose,expires_at,created_at) VALUES(?,?,?,?)")
    .bind(await sha256(token), purpose, now + 15 * 60 * 1000, now).run();
  return token;
}
async function consumeCsrfToken(env: Env, token: unknown, purpose: string) {
  if (typeof token !== "string" || token.length < 32 || token.length > 128) return false;
  const now = Date.now();
  const row = await env.AUTH_DB.prepare("DELETE FROM csrf_tokens WHERE token_hash=? AND purpose=? AND expires_at>? RETURNING token_hash")
    .bind(await sha256(token), purpose, now).first<{token_hash:string}>();
  return Boolean(row);
}
async function enforceRateLimit(env: Env, request: Request, route: "signup" | "login", email: string) {
  const ip = request.headers.get("cf-connecting-ip") ?? "unknown";
  const now = Date.now();
  await env.AUTH_DB.prepare("DELETE FROM auth_rate_limits WHERE expires_at<=?").bind(now).run();
  const rules = route === "signup"
    ? [{key: `signup:ip:${ip}`, limit: 5, windowMs: 60 * 60 * 1000}, {key: `signup:email:${email}`, limit: 3, windowMs: 60 * 60 * 1000}]
    : [{key: `login:ip:${ip}`, limit: 20, windowMs: 15 * 60 * 1000}, {key: `login:email:${email}`, limit: 10, windowMs: 15 * 60 * 1000}];
  for (const rule of rules) {
    const bucketHash = await sha256(rule.key);
    const cutoff = now - rule.windowMs;
    const row = await env.AUTH_DB.prepare(`INSERT INTO auth_rate_limits(bucket_hash,window_started_at,hit_count,expires_at)
      VALUES(?,?,1,?)
      ON CONFLICT(bucket_hash) DO UPDATE SET
        hit_count=CASE WHEN auth_rate_limits.window_started_at<=? THEN 1 ELSE auth_rate_limits.hit_count+1 END,
        window_started_at=CASE WHEN auth_rate_limits.window_started_at<=? THEN excluded.window_started_at ELSE auth_rate_limits.window_started_at END,
        expires_at=CASE WHEN auth_rate_limits.window_started_at<=? THEN excluded.expires_at ELSE auth_rate_limits.expires_at END
      RETURNING hit_count, window_started_at`)
      .bind(bucketHash, now, now + rule.windowMs * 2, cutoff, cutoff, cutoff)
      .first<{hit_count:number;window_started_at:number}>();
    if ((row?.hit_count ?? rule.limit + 1) > rule.limit) {
      const retryAfter = Math.max(1, Math.ceil(((row?.window_started_at ?? now) + rule.windowMs - now) / 1000));
      return new Response("Too many attempts. Please try again later.", {
        status: 429,
        headers: {"retry-after": String(retryAfter), "cache-control": "no-store"}
      });
    }
  }
  return null;
}
function csrfInput(token: string) {
  return `<input type="hidden" name="csrf_token" value="${escapeHtml(token)}">`;
}
async function createSession(env: Env, userId: string) {
  const token = randomToken();
  const now = new Date();
  await env.AUTH_DB.prepare("INSERT INTO auth_sessions(id_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)")
    .bind(await sha256(token), userId, new Date(now.getTime()+SESSION_TTL_SECONDS*1000).toISOString(), now.toISOString()).run();
  return token;
}
async function handleSignup(request: Request, env: Env) {
  if (!sameOrigin(request)) return json({error:"origin_rejected"},403);
  const data = await request.formData();
  if (!await consumeCsrfToken(env, data.get("csrf_token"), "signup")) return json({error:"csrf_rejected"},403);
  const email = String(data.get("email") ?? "").trim().toLowerCase();
  const password = String(data.get("password") ?? "");
  const limited = await enforceRateLimit(env, request, "signup", email);
  if (limited) return limited;
  if (!isAllowedMcpEmail(email)) return formError("Altare MCP registration is restricted to the authorized account.");
  if (!validEmail(email) || password.length < 12 || password.length > 256) return formError("Use a valid email and a password between 12 and 256 characters.");
  const id = crypto.randomUUID(), salt = randomToken(16), now = new Date().toISOString();
  try {
    await env.AUTH_DB.prepare("INSERT INTO users(id,email,password_hash,password_salt,created_at,updated_at) VALUES(?,?,?,?,?,?)")
      .bind(id,email,await passwordHash(password,salt),salt,now,now).run();
  } catch { return formError("If this address can be registered, a verification email will be sent."); }
  const token = randomToken();
  await env.AUTH_DB.prepare("INSERT INTO email_verification_tokens(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)")
    .bind(await sha256(token),id,new Date(Date.now()+VERIFY_TTL_SECONDS*1000).toISOString(),now).run();
  try { await sendVerification(env,email,token); }
  catch { return formError("Account created, but verification email could not be sent. Contact support before retrying."); }
  return page("Check your email", "<p>We sent a verification link. It expires in 24 hours.</p>");
}
async function handleVerify(url: URL, env: Env) {
  const token = url.searchParams.get("token") ?? "";
  if (token.length < 32 || token.length > 128) return formError("This verification link is invalid or expired.");
  const hash = await sha256(token), now = new Date().toISOString();
  const claim = `${now}#${randomToken(12)}`;
  await env.AUTH_DB.batch([
    env.AUTH_DB.prepare("UPDATE email_verification_tokens SET consumed_at=? WHERE token_hash=? AND consumed_at IS NULL AND expires_at>?").bind(claim,hash,now),
    env.AUTH_DB.prepare("UPDATE users SET email_verified_at=?,updated_at=? WHERE id=(SELECT user_id FROM email_verification_tokens WHERE token_hash=? AND consumed_at=?) AND email_verified_at IS NULL").bind(now,now,hash,claim)
  ]);
  const claimed = await env.AUTH_DB.prepare("SELECT user_id FROM email_verification_tokens WHERE token_hash=? AND consumed_at=?")
    .bind(hash,claim).first<{user_id:string}>();
  if (!claimed) return formError("This verification link is invalid or expired.");
  return page("Email verified", '<p>Your email is verified. <a href="/login">Sign in</a>.</p>');
}
async function handleLogin(request: Request, env: Env) {
  if (!sameOrigin(request)) return json({error:"origin_rejected"},403);
  const data = await request.formData();
  if (!await consumeCsrfToken(env, data.get("csrf_token"), "login")) return json({error:"csrf_rejected"},403);
  const email = String(data.get("email") ?? "").trim().toLowerCase();
  const password = String(data.get("password") ?? "");
  const limited = await enforceRateLimit(env, request, "login", email);
  if (limited) return limited;
  if (!isAllowedMcpEmail(email)) return formError("Email or password is incorrect.");
  const user = await env.AUTH_DB.prepare("SELECT id,password_hash,password_salt,email_verified_at FROM users WHERE email=?").bind(email).first<{id:string;password_hash:string;password_salt:string;email_verified_at:string|null}>();
  const actual = user ? await passwordHash(password,user.password_salt) : await passwordHash(password || "invalid-password", "constant-dummy-salt");
  if (!user || actual !== user.password_hash) return formError("Email or password is incorrect.");
  if (!user.email_verified_at) return formError("Verify your email before signing in.");
  const session = await createSession(env,user.id);
  const requestedReturn = String(data.get("return_to") ?? "/");
  let destination = new URL("/connections", request.url);
  try {
    const candidate = new URL(requestedReturn, request.url);
    if (candidate.origin === new URL(request.url).origin && candidate.pathname === "/authorize") destination = candidate;
  } catch {}
  const headers = new Headers({
    location: destination.toString(),
    "cache-control": "no-store"
  });
  headers.append("set-cookie", setSessionCookie(session));
  return new Response(null, { status: 303, headers });
}
async function authorize(request: Request, env: Env) {
  const oauth = oauthServer(env).getOAuthApi(env);
  const user = await currentUser(request,env);
  if (!user) {
    const returnTo = encodeURIComponent(new URL(request.url).pathname + new URL(request.url).search);
    return Response.redirect(new URL(`/login?return_to=${returnTo}`,request.url).toString(),302);
  }
  const remember = env.CONSENT_SECRET && env.CONSENT_SECRET.length >= 32
    ? { secret: env.CONSENT_SECRET, subject: user.id }
    : undefined;

  if (request.method === "GET") {
    let authRequest: AuthRequest;
    try {
      authRequest = await oauth.parseAuthRequest(request);
    } catch (error) {
      if (error instanceof AuthorizationError) return error.redirectTo ? Response.redirect(error.redirectTo.toString(),302) : new Response(error.description,{status:400});
      throw error;
    }
    const client = await oauth.lookupClient(authRequest.clientId);
    if (!client) return new Response("Unknown OAuth client",{status:400});

    if (remember && await oauth.isConsentRemembered(request, authRequest, remember)) {
      const { redirectTo } = await oauth.completeAuthorization({
        request: authRequest,
        userId: user.id,
        metadata: { clientName: client.clientName },
        scope: authRequest.scope.filter(scope => SCOPES.includes(scope)),
        props: { userId: user.id, email: user.email }
      });
      return Response.redirect(redirectTo.toString(),302);
    }

    const consent = await oauth.beginConsent(authRequest);
    const csrf = await issueCsrfToken(env, "authorize");
    const scopeInputs = authRequest.scope
      .filter(scope => SCOPES.includes(scope))
      .map(scope => `<input type="hidden" name="scope" value="${escapeHtml(scope)}">`)
      .join("");
    const response = page("Authorize Altare", `<p><strong>${escapeHtml(client.clientName ?? authRequest.clientId)}</strong> requests access to your Altare MCP account.</p><p>Permissions: ${escapeHtml(authRequest.scope.join(", "))}</p><form method="post">${csrfInput(csrf)}<input type="hidden" name="handle" value="${escapeHtml(consent.handle)}">${scopeInputs}<button name="decision" value="allow">Allow</button><button name="decision" value="deny">Deny</button></form>`);
    for (const [key, value] of consent.headers) response.headers.append(key, value);
    return response;
  }

  if (request.method !== "POST") return new Response("Method not allowed",{status:405,headers:{allow:"GET, POST"}});
  if (!sameOrigin(request)) return json({error:"origin_rejected"},403);
  const data = await request.formData();
  if (!await consumeCsrfToken(env, data.get("csrf_token"), "authorize")) return json({error:"csrf_rejected"},403);
  const handle = String(data.get("handle") ?? "");
  if (!handle || handle.length > 256) return new Response("Invalid consent session",{status:400});

  if (data.get("decision") !== "allow") {
    const denied = await oauth.denyConsent(request, handle);
    return new Response(null,{status:302,headers:denied.headers});
  }

  const approved = await oauth.approveConsent(request, handle, {
    scope: data.getAll("scope").map(String).filter(scope => SCOPES.includes(scope)),
    ...(remember ? { remember } : {})
  }).catch((error: unknown) => {
    if (error instanceof AuthorizationError) return null;
    throw error;
  });
  if (!approved) {
    return new Response("This authorization expired or was already used. Start again.", {
      status: 400,
      headers: { "cache-control": "no-store" }
    });
  }
  const approvedClient = await oauth.lookupClient(approved.request.clientId);
  const { redirectTo } = await oauth.completeAuthorization({
    request: approved.request,
    userId: user.id,
    metadata: { clientName: approvedClient?.clientName ?? approved.request.clientId },
    scope: approved.request.scope.filter(scope => SCOPES.includes(scope)),
    props: { userId: user.id, email: user.email }
  });
  const headers = new Headers(approved.headers);
  headers.set("Location", redirectTo.toString());
  return new Response(null,{status:302,headers});
}

export default class AltareAuth extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") return json({status:"ok",service:"altare-auth"});
    if (url.pathname === "/signup" && request.method === "GET") {
      const csrf = await issueCsrfToken(this.env, "signup");
      return page("Create Altare account", `<p>Registration is restricted to the authorized account.</p><form method="post">${csrfInput(csrf)}<label>Authorized email</label><input type="email" name="email" value="sameranede@gmail.com" required><label>Password (12+ characters)</label><input type="password" name="password" minlength="12" required><button>Create account</button></form><p><a href="/login">Sign in</a></p>`);
    }
    if (url.pathname === "/signup" && request.method === "POST") return handleSignup(request,this.env);
    if (url.pathname === "/verify" && request.method === "GET") return handleVerify(url,this.env);
    if (url.pathname === "/login" && request.method === "GET") {
      const returnTo = url.searchParams.get("return_to") ?? "/";
      let safeReturn = "/";
      try { const candidate = new URL(returnTo, request.url); if (candidate.origin === url.origin && candidate.pathname === "/authorize") safeReturn = candidate.pathname + candidate.search; } catch {}
      const csrf = await issueCsrfToken(this.env, "login");
      return page("Sign in to Altare", `<p>Access is restricted to the authorized account.</p><form method="post">${csrfInput(csrf)}<input type="hidden" name="return_to" value="${escapeHtml(safeReturn)}"><label>Authorized email</label><input type="email" name="email" value="sameranede@gmail.com" required><label>Password</label><input type="password" name="password" required><button>Sign in</button></form><p><a href="/signup">Create account</a></p>`);
    }
    if (url.pathname === "/login" && request.method === "POST") return handleLogin(request,this.env);
    if (url.pathname === "/connections" && request.method === "GET") {
      const user = await currentUser(request, this.env);
      if (!user) return Response.redirect(new URL("/login", request.url).toString(), 302);
      const oauth = oauthServer(this.env).getOAuthApi(this.env);
      const grants = await oauth.listUserGrants(user.id, {limit: 100});
      const csrf = await issueCsrfToken(this.env, "revoke-grant");
      const items = grants.items.map(grant => {
        const resource = Array.isArray(grant.resource) ? grant.resource.join(", ") : (grant.resource ?? "Legacy resource");
        const created = new Date(grant.createdAt * 1000).toISOString();
        return `<li><p><strong>${escapeHtml(grant.metadata?.clientName ?? grant.clientId)}</strong></p><p>Scopes: ${escapeHtml(grant.scope.join(", "))}</p><p>Resource: ${escapeHtml(resource)}</p><p>Created: ${escapeHtml(created)}</p><form method="post" action="/connections/revoke">${csrfInput(csrf)}<input type="hidden" name="grant_id" value="${escapeHtml(grant.id)}"><button>Revoke access</button></form></li>`;
      }).join("");
      return page("Connected MCP clients", `<p>Review and revoke applications that have access to your account.</p>${grants.items.length ? `<ul>${items}</ul>` : "<p>No active OAuth connections.</p>"}<p><a href="/logout">Sign out</a></p>`);
    }
    if (url.pathname === "/connections/revoke" && request.method === "POST") {
      if (!sameOrigin(request)) return json({error:"origin_rejected"},403);
      const user = await currentUser(request, this.env);
      if (!user) return Response.redirect(new URL("/login", request.url).toString(), 302);
      const data = await request.formData();
      if (!await consumeCsrfToken(this.env, data.get("csrf_token"), "revoke-grant")) return json({error:"csrf_rejected"},403);
      const grantId = String(data.get("grant_id") ?? "");
      if (!grantId || grantId.length > 256) return new Response("Invalid grant",{status:400});
      await oauthServer(this.env).getOAuthApi(this.env).revokeGrant(grantId, user.id);
      return Response.redirect(new URL("/connections", request.url).toString(),303);
    }
    if (url.pathname === "/logout" && request.method === "GET") {
      const user = await currentUser(request, this.env);
      if (!user) return Response.redirect(new URL("/login", request.url).toString(), 302);
      const csrf = await issueCsrfToken(this.env, "logout");
      return page("Sign out", `<p>Signed in as ${escapeHtml(user.email)}.</p><form method="post">${csrfInput(csrf)}<button>Sign out</button></form>`);
    }
    if (url.pathname === "/logout" && request.method === "POST") {
      if (!sameOrigin(request)) return json({error:"origin_rejected"},403);
      const data = await request.formData();
      if (!await consumeCsrfToken(this.env, data.get("csrf_token"), "logout")) return json({error:"csrf_rejected"},403);
      const token = cookie(request,"altare_session");
      if (token) await this.env.AUTH_DB.prepare("DELETE FROM auth_sessions WHERE id_hash=?").bind(await sha256(token)).run();
      return new Response(null,{status:303,headers:{location:"/login","set-cookie":clearSessionCookie(),"cache-control":"no-store"}});
    }
    if (url.pathname === "/authorize") return authorize(request,this.env);
    return oauthServer(this.env).fetch(request,this.env,this.ctx);
  }
  async validateToken(resource: string, token: string) {
    const validated = await oauthServer(this.env).validateToken(resource,token,this.env);
    if (!validated || !isAllowedMcpEmail(validated.props?.email)) return null;
    return validated;
  }
}