import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { request as httpsRequest } from 'node:https';
import { mkdtempSync, readFileSync, rmSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { createRemoteAnchorService, hashAnchorToken } from '../src/remote-anchor-service.mjs';

function certificates() {
  const dir = mkdtempSync(join(tmpdir(), 'private-anchor-bind-'));
  const paths = Object.fromEntries(['ca.key','ca.crt','server.key','server.csr','server.crt','server.ext','client.key','client.csr','client.crt','client.ext'].map((name) => [name, join(dir, name)]));
  const run = (...args) => execFileSync('openssl', args, { stdio: 'ignore' });
  run('req','-x509','-newkey','rsa:2048','-nodes','-keyout',paths['ca.key'],'-out',paths['ca.crt'],'-subj','/CN=Private Bind Test CA','-days','1');
  run('req','-newkey','rsa:2048','-nodes','-keyout',paths['server.key'],'-out',paths['server.csr'],'-subj','/CN=localhost');
  writeFileSync(paths['server.ext'], 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n');
  run('x509','-req','-in',paths['server.csr'],'-CA',paths['ca.crt'],'-CAkey',paths['ca.key'],'-CAcreateserial','-out',paths['server.crt'],'-days','1','-extfile',paths['server.ext']);
  run('req','-newkey','rsa:2048','-nodes','-keyout',paths['client.key'],'-out',paths['client.csr'],'-subj','/CN=private-bind-test-client');
  writeFileSync(paths['client.ext'], 'extendedKeyUsage=clientAuth\n');
  run('x509','-req','-in',paths['client.csr'],'-CA',paths['ca.crt'],'-CAkey',paths['ca.key'],'-CAcreateserial','-out',paths['client.crt'],'-days','1','-extfile',paths['client.ext']);
  const fingerprint = createHash('sha256').update(execFileSync('openssl', ['x509','-in',paths['client.crt'],'-outform','DER'])).digest('hex');
  return { dir, ca: readFileSync(paths['ca.crt']), key: readFileSync(paths['server.key']), cert: readFileSync(paths['server.crt']), clientKey: readFileSync(paths['client.key']), clientCert: readFileSync(paths['client.crt']), fingerprint };
}
async function listen(service) {
  service.server.listen(0, '127.0.0.1');
  await once(service.server, 'listening');
  return service.server.address().port;
}
function healthProbe(port, tls) {
  return new Promise((resolve, reject) => {
    const req = httpsRequest({ hostname: 'localhost', port, path: '/health', method: 'GET', ca: tls.ca, cert: tls.clientCert, key: tls.clientKey, rejectUnauthorized: true, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
    });
    req.on('error', reject); req.end();
  });
}
test('private anchor binding requires a private interface, explicit acknowledgement and exact peer allowlist', () => {
  const tls = certificates(); const directory = mkdtempSync(join(tmpdir(), 'private-anchor-config-')); chmodSync(directory, 0o700);
  try {
    const common = { databasePath: join(directory, 'anchor.sqlite'), key: tls.key, cert: tls.cert, ca: tls.ca, clients: [{ id: 'private-client', certFingerprintSha256: tls.fingerprint, tokenSha256: hashAnchorToken('unit-test-token-12345678901234567890'), permissions: ['read'], anchorIds: ['test-anchor'] }] };
    assert.throws(() => createRemoteAnchorService({ ...common, host: '0.0.0.0' }), /private binding requires/);
    assert.throws(() => createRemoteAnchorService({ ...common, host: '10.20.0.10' }), /private binding requires/);
    assert.throws(() => createRemoteAnchorService({ ...common, host: '10.20.0.10', privateNetworkAcknowledged: true }), /private binding requires/);
    assert.throws(() => createRemoteAnchorService({ ...common, host: '203.0.113.10', privateNetworkAcknowledged: true, allowedPeerAddresses: ['10.20.0.11'] }), /private binding requires/);
    assert.throws(() => createRemoteAnchorService({ ...common, host: '10.20.0.10', privateNetworkAcknowledged: true, allowedPeerAddresses: ['203.0.113.11'] }), /private binding requires/);
  } finally { rmSync(directory, { recursive: true, force: true }); rmSync(tls.dir, { recursive: true, force: true }); }
});
test('private binding rejects loopback peers not present in the exact private IP allowlist', async () => {
  const tls = certificates(); const directory = mkdtempSync(join(tmpdir(), 'private-anchor-peer-')); chmodSync(directory, 0o700);
  const service = createRemoteAnchorService({
    databasePath: join(directory, 'anchor.sqlite'), key: tls.key, cert: tls.cert, ca: tls.ca,
    clients: [{ id: 'private-client', certFingerprintSha256: tls.fingerprint, tokenSha256: hashAnchorToken('unit-test-token-12345678901234567890'), permissions: ['read'], anchorIds: ['test-anchor'] }],
    host: '10.20.0.10', privateNetworkAcknowledged: true, allowedPeerAddresses: ['10.20.0.11'],
  });
  try {
    const port = await listen(service);
    const response = await healthProbe(port, tls);
    assert.equal(response.status, 403);
    assert.equal(response.body.error.code, 'CLIENT_NETWORK_NOT_ALLOWED');
  } finally {
    if (service.server.listening) await new Promise((resolve) => service.server.close(resolve));
    service.closeDatabase(); rmSync(directory, { recursive: true, force: true }); rmSync(tls.dir, { recursive: true, force: true });
  }
});
