import { createServer } from 'node:https';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { isIP } from 'node:net';

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const FINGERPRINT_PATTERN = /^[A-Fa-f0-9]{64}$/;
const TOKEN_HASH_PATTERN = /^[a-f0-9]{64}$/;
const ROUTE_PATTERN = /^\/v1\/anchors\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})(?:\/(advance))?$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
function normalizeIpAddress(address) {
  if (typeof address !== 'string') return '';
  const value = address.toLowerCase();
  return value.startsWith('::ffff:') ? value.slice(7) : value;
}
function isPrivateIpAddress(address) {
  const value = normalizeIpAddress(address);
  if (isIP(value) === 4) {
    const [a, b] = value.split('.').map(Number);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  if (isIP(value) === 6) return (Number.parseInt(value.split(':')[0] || '0', 16) & 0xfe00) === 0xfc00;
  return false;
}

function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function safeEqualHex(actual, expected) {
  if (typeof actual !== 'string' || typeof expected !== 'string' || !/^[a-f0-9]{64}$/.test(actual) || !TOKEN_HASH_PATTERN.test(expected)) return false;
  return timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
}
function positiveInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 1) throw new TypeError(`${name} must be a positive safe integer`);
}
function validateClients(clients) {
  if (!Array.isArray(clients) || clients.length < 1 || clients.length > 256) throw new TypeError('clients must contain 1..256 entries');
  const ids = new Set(); const fingerprints = new Set();
  return clients.map((client) => {
    if (!client || typeof client.id !== 'string' || !ID_PATTERN.test(client.id) || ids.has(client.id)) throw new TypeError('client id is invalid or duplicated');
    if (typeof client.certFingerprintSha256 !== 'string' || !FINGERPRINT_PATTERN.test(client.certFingerprintSha256) || fingerprints.has(client.certFingerprintSha256.toLowerCase())) throw new TypeError('client certificate fingerprint is invalid or duplicated');
    if (typeof client.tokenSha256 !== 'string' || !TOKEN_HASH_PATTERN.test(client.tokenSha256)) throw new TypeError('client tokenSha256 must be a lowercase SHA-256 hex digest');
    if (!Array.isArray(client.permissions) || client.permissions.length < 1 || client.permissions.some((x) => !['read', 'advance', 'provision'].includes(x))) throw new TypeError('client permissions are invalid');
    if (!Array.isArray(client.anchorIds) || client.anchorIds.length < 1 || client.anchorIds.some((x) => typeof x !== 'string' || !ID_PATTERN.test(x))) throw new TypeError('client anchorIds must be a non-empty allowlist');
    ids.add(client.id); fingerprints.add(client.certFingerprintSha256.toLowerCase());
    return Object.freeze({ id: client.id, fingerprint: client.certFingerprintSha256.toLowerCase(), tokenSha256: client.tokenSha256, permissions: new Set(client.permissions), anchorIds: new Set(client.anchorIds) });
  });
}

function openDatabase(filename) {
  const path = resolve(filename);
  const directory = dirname(path);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const dirStat = lstatSync(directory);
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink() || (dirStat.mode & 0o077) !== 0) throw new Error('anchor database directory must be a real directory with 0700-or-stricter permissions');
  if (existsSync(path)) {
    const fileStat = lstatSync(path);
    if (!fileStat.isFile() || fileStat.isSymbolicLink() || (fileStat.mode & 0o077) !== 0) throw new Error('anchor database must be a regular file with 0600-or-stricter permissions');
  }
  const db = new DatabaseSync(path);
  chmodSync(path, 0o600);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    PRAGMA trusted_schema = OFF;
    CREATE TABLE IF NOT EXISTS anchors (
      anchor_id TEXT PRIMARY KEY,
      generation INTEGER NOT NULL CHECK (generation >= 0),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS anchor_audit (
      sequence INTEGER PRIMARY KEY AUTOINCREMENT,
      anchor_id TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      action TEXT NOT NULL CHECK (action IN ('provision','read','advance','conflict')),
      expected_generation INTEGER,
      resulting_generation INTEGER,
      outcome TEXT NOT NULL CHECK (outcome IN ('success','conflict')),
      request_id TEXT NOT NULL,
      created_at TEXT NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS anchor_audit_anchor_sequence ON anchor_audit(anchor_id, sequence);
    CREATE TRIGGER IF NOT EXISTS anchor_audit_no_update BEFORE UPDATE ON anchor_audit BEGIN SELECT RAISE(ABORT, 'anchor audit is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS anchor_audit_no_delete BEFORE DELETE ON anchor_audit BEGIN SELECT RAISE(ABORT, 'anchor audit is append-only'); END;
  `);
  return db;
}

/**
 * Local reference implementation of the HTTPS/mTLS monotonic-anchor protocol.
 * Bind to loopback by default. A remote deployment needs a separately operated host,
 * protected storage, certificate lifecycle, backups and network controls.
 */
export function createRemoteAnchorService({
  databasePath, key, cert, ca, clients, host = '127.0.0.1', port = 0,
  maxBodyBytes = 1024, rateLimit = 120, rateWindowMs = 60_000,
  maxRateLimitBuckets = 1024, requestTimeoutMs = 10_000,
  headersTimeoutMs = 5_000, keepAliveTimeoutMs = 2_000, now = Date.now,
  privateNetworkAcknowledged = false, allowedPeerAddresses = [],
} = {}) {
  if (typeof databasePath !== 'string' || !databasePath.trim()) throw new TypeError('databasePath is required');
  for (const [name, value] of Object.entries({ key, cert, ca })) if (!(Buffer.isBuffer(value) || typeof value === 'string') || Buffer.byteLength(value) < 32 || Buffer.byteLength(value) > 128 * 1024) throw new TypeError(`${name} must contain bounded PEM material`);
  const loopbackBinding = LOOPBACK_HOSTS.has(host);
  if (loopbackBinding) {
    if (privateNetworkAcknowledged !== false || !Array.isArray(allowedPeerAddresses) || allowedPeerAddresses.length !== 0) throw new TypeError('loopback binding must not specify private-network acknowledgement or peer allowlists');
  } else if (!isPrivateIpAddress(host)) {
    throw new TypeError('host must remain loopback or use a specific RFC1918/ULA private address; wildcard and public binds are unsupported');
  } else if (privateNetworkAcknowledged !== true || !Array.isArray(allowedPeerAddresses)
    || allowedPeerAddresses.length < 1 || allowedPeerAddresses.length > 64 || allowedPeerAddresses.some((address) => !isPrivateIpAddress(address))) {
    throw new TypeError('private binding requires an explicit acknowledgement and 1..64 exact RFC1918/ULA peer addresses');
  }
  const allowedPeers = new Set(allowedPeerAddresses.map(normalizeIpAddress));
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new TypeError('port must be 0..65535');
  for (const [name, value] of Object.entries({ maxBodyBytes, rateLimit, rateWindowMs, maxRateLimitBuckets, requestTimeoutMs, headersTimeoutMs, keepAliveTimeoutMs })) positiveInteger(value, name);
  if (maxBodyBytes > 16 * 1024 || headersTimeoutMs > requestTimeoutMs) throw new TypeError('request bounds are invalid');
  const principals = validateClients(clients);
  const db = openDatabase(databasePath);
  const selectAnchor = db.prepare('SELECT generation FROM anchors WHERE anchor_id = ?');
  const insertAnchor = db.prepare('INSERT INTO anchors(anchor_id,generation,created_at,updated_at) VALUES(?,?,?,?)');
  const updateAnchor = db.prepare('UPDATE anchors SET generation = ?, updated_at = ? WHERE anchor_id = ? AND generation = ?');
  const insertAudit = db.prepare('INSERT INTO anchor_audit(anchor_id,actor_id,action,expected_generation,resulting_generation,outcome,request_id,created_at) VALUES(?,?,?,?,?,?,?,?)');
  const auditCount = db.prepare('SELECT COUNT(*) AS count FROM anchor_audit');
  const auditRows = db.prepare('SELECT sequence,anchor_id,actor_id,action,expected_generation,resulting_generation,outcome,request_id,created_at FROM anchor_audit ORDER BY sequence');
  const buckets = new Map(); let lastSweep = 0;

  function send(res, status, payload, extra = {}) {
    if (res.destroyed || res.writableEnded) return;
    const body = JSON.stringify(payload);
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(body), 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', ...extra });
    res.end(body);
  }
  function audit(anchorId, actorId, action, expected, resulting, outcome, requestId) {
    insertAudit.run(anchorId, actorId, action, expected ?? null, resulting ?? null, outcome, requestId, new Date(now()).toISOString());
  }
  function authorize(req, permission, anchorId) {
    const peer = req.socket.getPeerCertificate();
    if (!req.socket.authorized || !peer?.raw) return null;
    const fingerprint = sha256(peer.raw);
    const header = req.headers.authorization;
    if (typeof header !== 'string' || !header.startsWith('Bearer ') || header.length > 4103) return null;
    const tokenHash = sha256(header.slice(7));
    const principal = principals.find((candidate) => candidate.fingerprint === fingerprint && safeEqualHex(tokenHash, candidate.tokenSha256));
    if (!principal || !principal.permissions.has(permission) || (anchorId && !principal.anchorIds.has('*') && !principal.anchorIds.has(anchorId))) return null;
    return principal;
  }
  function allowRequest(principalId) {
    const time = now();
    if (time - lastSweep >= rateWindowMs) {
      for (const [id, bucket] of buckets) if (time - bucket.start >= rateWindowMs) buckets.delete(id);
      lastSweep = time;
    }
    const bucket = buckets.get(principalId);
    if (bucket && time - bucket.start < rateWindowMs) { if (bucket.count >= rateLimit) return false; bucket.count++; return true; }
    if (!bucket && buckets.size >= maxRateLimitBuckets) return false;
    buckets.set(principalId, { start: time, count: 1 }); return true;
  }
  async function readJson(req) {
    if (req.headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') { req.resume(); const error = new Error('Content-Type must be application/json'); error.status = 415; error.code = 'UNSUPPORTED_MEDIA_TYPE'; throw error; }
    if (req.headers['content-length'] !== undefined && Number(req.headers['content-length']) > maxBodyBytes) { req.resume(); const error = new Error('Request body too large'); error.status = 413; error.code = 'BODY_TOO_LARGE'; throw error; }
    const chunks = []; let size = 0; let overflow = false;
    for await (const chunk of req) { size += chunk.length; if (size > maxBodyBytes) { overflow = true; chunks.length = 0; } else if (!overflow) chunks.push(chunk); }
    if (overflow) { const error = new Error('Request body too large'); error.status = 413; error.code = 'BODY_TOO_LARGE'; throw error; }
    try { const value = JSON.parse(Buffer.concat(chunks).toString('utf8')); if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(); return value; }
    catch { const error = new Error('Request body must be a JSON object'); error.status = 400; error.code = 'INVALID_JSON'; throw error; }
  }

  const server = createServer({ key, cert, ca, requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.2' }, async (req, res) => {
    const requestId = typeof req.headers['x-request-id'] === 'string' && /^[A-Za-z0-9._:-]{1,80}$/.test(req.headers['x-request-id']) ? req.headers['x-request-id'] : randomUUID();
    try {
      if (!loopbackBinding && !allowedPeers.has(normalizeIpAddress(req.socket.remoteAddress))) return send(res, 403, { error: { code: 'CLIENT_NETWORK_NOT_ALLOWED' } });
      if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//') || req.url.includes('\\')) return send(res, 400, { error: { code: 'INVALID_REQUEST_TARGET' } });
      const url = new URL(req.url, 'https://localhost');
      if (url.search || url.hash) return send(res, 400, { error: { code: 'INVALID_REQUEST_TARGET' } });
      if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { status: 'ok' });
      const match = url.pathname.match(ROUTE_PATTERN);
      if (!match) return send(res, 404, { error: { code: 'NOT_FOUND' } });
      const anchorId = match[1]; const advanceRoute = match[2] === 'advance';
      const permission = req.method === 'GET' && !advanceRoute ? 'read' : req.method === 'POST' && advanceRoute ? 'advance' : req.method === 'PUT' && !advanceRoute ? 'provision' : null;
      if (!permission) return send(res, 404, { error: { code: 'NOT_FOUND' } });
      const principal = authorize(req, permission, anchorId);
      if (!principal) return send(res, 401, { error: { code: 'UNAUTHORIZED' } });
      if (!allowRequest(principal.id)) return send(res, 429, { error: { code: 'RATE_LIMITED' } }, { 'retry-after': String(Math.ceil(rateWindowMs / 1000)) });

      if (req.method === 'GET') {
        const row = selectAnchor.get(anchorId);
        if (!row) return send(res, 404, { error: { code: 'ANCHOR_NOT_FOUND' } });
        audit(anchorId, principal.id, 'read', null, row.generation, 'success', requestId);
        return send(res, 200, { generation: row.generation });
      }
      const body = await readJson(req);
      if (req.method === 'PUT') {
        if (body.generation !== 0 || Object.keys(body).some((keyName) => keyName !== 'generation')) return send(res, 400, { error: { code: 'INVALID_INITIAL_GENERATION' } });
        const timestamp = new Date(now()).toISOString();
        db.exec('BEGIN IMMEDIATE');
        try { insertAnchor.run(anchorId, 0, timestamp, timestamp); audit(anchorId, principal.id, 'provision', null, 0, 'success', requestId); db.exec('COMMIT'); }
        catch (error) { db.exec('ROLLBACK'); if (String(error.message).includes('UNIQUE')) return send(res, 409, { error: { code: 'ANCHOR_ALREADY_EXISTS' } }); throw error; }
        return send(res, 201, { generation: 0 });
      }
      const { expected, next } = body;
      if (Object.keys(body).length !== 2 || !Number.isSafeInteger(expected) || expected < 0 || !Number.isSafeInteger(next) || next !== expected + 1) return send(res, 400, { error: { code: 'INVALID_CAS' } });
      db.exec('BEGIN IMMEDIATE');
      try {
        const row = selectAnchor.get(anchorId);
        if (!row) { db.exec('ROLLBACK'); return send(res, 404, { error: { code: 'ANCHOR_NOT_FOUND' } }); }
        if (row.generation !== expected) {
          audit(anchorId, principal.id, 'conflict', expected, row.generation, 'conflict', requestId);
          db.exec('COMMIT');
          return send(res, 409, { error: { code: 'CAS_CONFLICT' } });
        }
        const changed = updateAnchor.run(next, new Date(now()).toISOString(), anchorId, expected);
        if (Number(changed.changes) !== 1) throw new Error('atomic anchor update affected an unexpected number of rows');
        audit(anchorId, principal.id, 'advance', expected, next, 'success', requestId);
        db.exec('COMMIT');
        return send(res, 200, { generation: next });
      } catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; }
    } catch (error) {
      const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
      send(res, status, { error: { code: status === 500 ? 'INTERNAL_ERROR' : error.code, message: status === 500 ? 'Request could not be completed' : error.message } });
    }
  });
  server.requestTimeout = requestTimeoutMs; server.headersTimeout = headersTimeoutMs; server.keepAliveTimeout = keepAliveTimeoutMs; server.maxRequestsPerSocket = 100;
  return Object.freeze({ server, closeDatabase() { db.close(); }, getAuditCount() { return Number(auditCount.get().count); }, getAuditLog() { return auditRows.all(); } });
}

export function hashAnchorToken(token) {
  if (typeof token !== 'string' || token.length < 24 || token.length > 4096 || /[\r\n]/.test(token)) throw new TypeError('token must be 24..4096 characters without line breaks');
  return sha256(token);
}
