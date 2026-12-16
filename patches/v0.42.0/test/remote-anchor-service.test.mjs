import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { request as httpsRequest } from 'node:https';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { createRemoteAnchorService, hashAnchorToken } from '../src/remote-anchor-service.mjs';
import { createHttpsGenerationAnchor } from '../src/https-generation-anchor.mjs';

function certificates() {
  const dir = mkdtempSync(join(tmpdir(), 'remote-anchor-tls-'));
  const paths = Object.fromEntries(['ca.key','ca.crt','server.key','server.csr','server.crt','server.ext','client.key','client.csr','client.crt','client.ext'].map((name) => [name, join(dir, name)]));
  const run = (...args) => execFileSync('openssl', args, { stdio: 'ignore' });
  run('req','-x509','-newkey','rsa:2048','-nodes','-keyout',paths['ca.key'],'-out',paths['ca.crt'],'-subj','/CN=Remote Anchor Test CA','-days','1');
  run('req','-newkey','rsa:2048','-nodes','-keyout',paths['server.key'],'-out',paths['server.csr'],'-subj','/CN=localhost');
  writeFileSync(paths['server.ext'], 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n');
  run('x509','-req','-in',paths['server.csr'],'-CA',paths['ca.crt'],'-CAkey',paths['ca.key'],'-CAcreateserial','-out',paths['server.crt'],'-days','1','-extfile',paths['server.ext']);
  run('req','-newkey','rsa:2048','-nodes','-keyout',paths['client.key'],'-out',paths['client.csr'],'-subj','/CN=anchor-test-client');
  writeFileSync(paths['client.ext'], 'extendedKeyUsage=clientAuth\n');
  run('x509','-req','-in',paths['client.csr'],'-CA',paths['ca.crt'],'-CAkey',paths['ca.key'],'-CAcreateserial','-out',paths['client.crt'],'-days','1','-extfile',paths['client.ext']);
  const ca = readFileSync(paths['ca.crt']); const clientCert = readFileSync(paths['client.crt']);
  const fingerprint = createHash('sha256').update(Buffer.from(execFileSync('openssl', ['x509','-in',paths['client.crt'],'-outform','DER']))).digest('hex');
  return { dir, ca, key: readFileSync(paths['server.key']), cert: readFileSync(paths['server.crt']), clientKey: readFileSync(paths['client.key']), clientCert, fingerprint };
}

function request({ endpoint, tls, token, method, path, body }) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const url = new URL(path, endpoint);
    const req = httpsRequest({ hostname: url.hostname, port: url.port, path: url.pathname, method, ca: tls.ca, cert: tls.clientCert, key: tls.clientKey, rejectUnauthorized: true, agent: false, headers: { authorization: `*** ...(payload ? { 'content-type': 'application/json', 'content-length': String(payload.length) } : {}) } }, (res) => {
      const chunks = []; res.on('data', (chunk) => chunks.push(chunk)); res.on('end', () => {
        let parsed = {}; try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {}
        resolve({ status: res.statusCode, body: parsed });
      });
    });
    req.on('error', reject); if (payload) req.write(payload); req.end();
  });
}

async function listen(service) {
  service.server.listen(0, '127.0.0.1'); await once(service.server, 'listening');
  return `https://localhost:${service.server.address().port}`;
}
async function stop(service) {
  if (service.server.listening) await new Promise((resolve) => service.server.close(resolve));
  service.closeDatabase();
}

const TOKEN = 'remote-anchor-test-token-123456789';
function createService(tls, databasePath, permissions = ['read','advance','provision']) {
  return createRemoteAnchorService({
    databasePath, key: tls.key, cert: tls.cert, ca: tls.ca,
    clients: [{ id: 'recovery-client', certFingerprintSha256: tls.fingerprint, tokenSha256: hashAnchorToken(TOKEN), permissions, anchorIds: ['test-anchor'] }],
  });
}

test('remote anchor service provisions, atomically advances, persists across restart and audits', async () => {
  const tls = certificates(); const directory = mkdtempSync(join(tmpdir(), 'remote-anchor-db-')); chmodSync(directory, 0o700);
  const databasePath = join(directory, 'anchors.sqlite'); let service;
  try {
    service = createService(tls, databasePath); let endpoint = await listen(service);
    const provision = await request({ endpoint, tls, token: TOKEN, method: 'PUT', path: '/v1/anchors/test-anchor', body: { generation: 0 } });
    assert.equal(provision.status, 201); assert.deepEqual(provision.body, { generation: 0 });
    const duplicate = await request({ endpoint, tls, token: TOKEN, method: 'PUT', path: '/v1/anchors/test-anchor', body: { generation: 0 } });
    assert.equal(duplicate.status, 409);

    const anchor = createHttpsGenerationAnchor({ endpoint, anchorId: 'test-anchor', ca: tls.ca, clientCert: tls.clientCert, clientKey: tls.clientKey, bearerToken: TOKEN });
    assert.equal(await anchor.readGeneration(), 0);
    const results = await Promise.allSettled([anchor.advance(0, 1), anchor.advance(0, 1)]);
    assert.equal(results.filter((x) => x.status === 'fulfilled').length, 1);
    assert.equal(results.filter((x) => x.status === 'rejected' && /conflict/.test(x.reason.message)).length, 1);
    assert.equal(await anchor.readGeneration(), 1);
    assert.ok(service.getAuditCount() >= 5);
    const log = service.getAuditLog();
    assert.ok(log.some((row) => row.action === 'advance' && row.expected_generation === 0 && row.resulting_generation === 1 && row.outcome === 'success'));
    assert.ok(log.some((row) => row.action === 'conflict' && row.outcome === 'conflict'));

    await stop(service); service = null;
    service = createService(tls, databasePath); endpoint = await listen(service);
    const afterRestart = createHttpsGenerationAnchor({ endpoint, anchorId: 'test-anchor', ca: tls.ca, clientCert: tls.clientCert, clientKey: tls.clientKey, bearerToken: TOKEN });
    assert.equal(await afterRestart.readGeneration(), 1);
    await stop(service); service = null;

    const db = new DatabaseSync(databasePath);
    assert.throws(() => db.prepare('UPDATE anchor_audit SET outcome = ? WHERE sequence = 1').run('conflict'), /append-only/);
    assert.throws(() => db.prepare('DELETE FROM anchor_audit WHERE sequence = 1').run(), /append-only/);
    db.close();
  } finally {
    if (service) await stop(service);
    rmSync(directory, { recursive: true, force: true }); rmSync(tls.dir, { recursive: true, force: true });
  }
});

test('remote anchor service enforces mTLS, bearer identity, permissions, scope and safe loopback binding', async () => {
  const tls = certificates(); const directory = mkdtempSync(join(tmpdir(), 'remote-anchor-auth-')); chmodSync(directory, 0o700);
  let service;
  try {
    assert.throws(() => createRemoteAnchorService({ databasePath: join(directory, 'bad.sqlite'), key: tls.key, cert: tls.cert, ca: tls.ca, clients: [], host: '0.0.0.0' }), /private binding requires/);
    assert.throws(() => createRemoteAnchorService({ databasePath: join(directory, 'private-no-ack.sqlite'), key: tls.key, cert: tls.cert, ca: tls.ca, clients: [], host: '10.20.0.10' }), /private binding requires/);
    assert.throws(() => createRemoteAnchorService({ databasePath: join(directory, 'private-no-peers.sqlite'), key: tls.key, cert: tls.cert, ca: tls.ca, clients: [], host: '10.20.0.10', privateNetworkAcknowledged: true }), /private binding requires/);
    assert.throws(() => createRemoteAnchorService({ databasePath: join(directory, 'public.sqlite'), key: tls.key, cert: tls.cert, ca: tls.ca, clients: [], host: '203.0.113.10', privateNetworkAcknowledged: true, allowedPeerAddresses: ['10.20.0.11'] }), /private binding requires/);
    const privateService = createRemoteAnchorService({
      databasePath: join(directory, 'private-allowlist.sqlite'), key: tls.key, cert: tls.cert, ca: tls.ca,
      clients: [{ id: 'private-client', certFingerprintSha256: tls.fingerprint, tokenSha256: hashAnchorToken(TOKEN), permissions: ['read'], anchorIds: ['test-anchor'] }],
      host: '10.20.0.10', privateNetworkAcknowledged: true, allowedPeerAddresses: ['10.20.0.11'],
    });
    const privateEndpoint = await listen(privateService);
    const nonAllowlistedPeer = await request({ endpoint: privateEndpoint, tls, token: TOKEN, method: 'GET', path: '/health' });
    assert.equal(nonAllowlistedPeer.status, 403);
    assert.equal(nonAllowlistedPeer.body.error.code, 'CLIENT_NETWORK_NOT_ALLOWED');
    await stop(privateService);
    const databasePath = join(directory, 'anchors.sqlite');
    service = createService(tls, databasePath); let endpoint = await listen(service);
    const provision = await request({ endpoint, tls, token: TOKEN, method: 'PUT', path: '/v1/anchors/test-anchor', body: { generation: 0 } });
    assert.equal(provision.status, 201);
    await stop(service); service = null;
    service = createService(tls, databasePath, ['read']); endpoint = await listen(service);
    const badToken = await request({ endpoint, tls, token: 'wrong-token-value-123456789', method: 'GET', path: '/v1/anchors/test-anchor' });
    assert.equal(badToken.status, 401);
    const outOfScope = await request({ endpoint, tls, token: TOKEN, method: 'GET', path: '/v1/anchors/other-anchor' });
    assert.equal(outOfScope.status, 401);
    const allowedRead = await request({ endpoint, tls, token: TOKEN, method: 'GET', path: '/v1/anchors/test-anchor' });
    assert.equal(allowedRead.status, 200);
    const deniedAdvance = await request({ endpoint, tls, token: TOKEN, method: 'POST', path: '/v1/anchors/test-anchor/advance', body: { expected: 0, next: 1 } });
    assert.equal(deniedAdvance.status, 401);
  } finally {
    if (service) await stop(service);
    rmSync(directory, { recursive: true, force: true }); rmSync(tls.dir, { recursive: true, force: true });
  }
});
