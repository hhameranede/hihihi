import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, chmodSync, writeFileSync, readFileSync, statSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync, sign as signBytes } from 'node:crypto';
import { runAnchorHostPreflight, writeAnchorHostPreflightReport } from '../src/anchor-host-preflight.mjs';
import { validateAnchorHostEvidence, writeAnchorHostEvidenceValidation } from '../src/anchor-host-evidence-validator.mjs';

const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
function canonicalize(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
function signed(value, keyId, privateKey) {
  const unsigned = { ...value }; delete unsigned.signature;
  return { ...unsigned, signature: { algorithm: 'Ed25519', keyId, value: signBytes(null, Buffer.from(canonicalize(unsigned)), privateKey).toString('base64') } };
}
function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'anchor-evidence-test-')); chmodSync(root, 0o700);
  const sourceDir = join(root, 'source'); const recoveryDir = join(root, 'recovery');
  mkdirSync(sourceDir, { mode: 0o700 }); mkdirSync(recoveryDir, { mode: 0o700 });
  chmodSync(sourceDir, 0o700); chmodSync(recoveryDir, 0o700);
  const evidenceDir = join(root, 'evidence'); mkdirSync(evidenceDir, { mode: 0o700 }); chmodSync(evidenceDir, 0o700);
  const sourceReportPath = join(root, 'source-report.json'); const recoveryReportPath = join(root, 'recovery-report.json');
  const source = runAnchorHostPreflight({ role: 'source', hostLabel: 'host-a', dataDirectory: sourceDir, minimumFreeBytes: 0 });
  const recovery = runAnchorHostPreflight({ role: 'recovery', hostLabel: 'host-b', dataDirectory: recoveryDir, minimumFreeBytes: 0 });
  writeAnchorHostPreflightReport(source, sourceReportPath); writeAnchorHostPreflightReport(recovery, recoveryReportPath);
  const manifestKeys = generateKeyPairSync('ed25519'); const operatorKeys = generateKeyPairSync('ed25519');
  const trustedSigners = [
    { keyId: 'manifest-key', publicKeyPem: manifestKeys.publicKey.export({ type: 'spki', format: 'pem' }), roles: ['manifest-authority'] },
    { keyId: 'operator-key', publicKeyPem: operatorKeys.publicKey.export({ type: 'spki', format: 'pem' }), roles: ['independent-operator'] },
  ];
  const failureDomains = {}; const evidencePaths = {};
  for (const domain of ['administration', 'storage', 'power', 'network', 'provider']) {
    const evidencePath = join(evidenceDir, `${domain}.json`);
    const evidence = signed({ schemaVersion: 1, kind: 'anchor-failure-domain-evidence', domain,
      runId: 'dr-run-2026-12-16-001', sourceHostLabel: 'host-a', recoveryHostLabel: 'host-b',
      distinct: true, verifiedByRole: 'independent-operator', verifiedAt: new Date().toISOString(),
      observations: [`Independent operator verified ${domain} separation for this host pair.`] }, 'operator-key', operatorKeys.privateKey);
    const bytes = Buffer.from(JSON.stringify(evidence)); writeFileSync(evidencePath, bytes, { mode: 0o600 }); chmodSync(evidencePath, 0o600);
    evidencePaths[domain] = evidencePath;
    failureDomains[domain] = { distinct: true, evidencePath, evidenceSha256: digest(bytes), verifiedByRole: 'independent-operator' };
  }
  const manifest = signed({ schemaVersion: 2, kind: 'anchor-remote-host-acceptance-evidence',
    runId: 'dr-run-2026-12-16-001', generatedAt: new Date().toISOString(),
    hosts: { source: { reportPath: sourceReportPath, reportSha256: digest(readFileSync(sourceReportPath)) },
      recovery: { reportPath: recoveryReportPath, reportSha256: digest(readFileSync(recoveryReportPath)) } },
    failureDomains }, 'manifest-key', manifestKeys.privateKey);
  return { root, manifest, sourceReportPath, recoveryReportPath, trustedSigners, evidencePaths, manifestKeys, operatorKeys };
}

test('validates paired preflight evidence but never certifies remote DR', () => {
  const f = fixture();
  try {
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, true, JSON.stringify(report.checks));
    assert.equal(report.status, 'preflight_evidence_validated');
    assert.equal(report.acceptanceStatus, 'not_certified');
    const out = join(f.root, 'validation.json');
    assert.equal(writeAnchorHostEvidenceValidation(report, out).mode, '0600');
    assert.equal(statSync(out).mode & 0o777, 0o600);
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).acceptanceStatus, 'not_certified');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects tampered preflight report digest', () => {
  const f = fixture();
  try {
    writeFileSync(f.sourceReportPath, `${readFileSync(f.sourceReportPath, 'utf8')} `, { mode: 0o600 });
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.equal(report.checks.find((c) => c.code === 'source_report_sha256').status, 'failed');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects identical host labels and data directory paths', () => {
  const f = fixture();
  try {
    const recovery = JSON.parse(readFileSync(f.recoveryReportPath, 'utf8'));
    recovery.hostLabel = 'host-a'; recovery.dataDirectory = JSON.parse(readFileSync(f.sourceReportPath, 'utf8')).dataDirectory;
    writeFileSync(f.recoveryReportPath, JSON.stringify(recovery), { mode: 0o600 });
    f.manifest.hosts.recovery.reportSha256 = digest(readFileSync(f.recoveryReportPath));
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.checks.find((c) => c.code === 'host_labels_distinct').status, 'failed');
    assert.equal(report.checks.find((c) => c.code === 'data_directories_distinct').status, 'failed');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects missing failure-domain attestations', () => {
  const f = fixture();
  try {
    delete f.manifest.failureDomains.power;
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.equal(report.checks.find((c) => c.code === 'failure_domain_power_attested').status, 'failed');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects a preflight report with unsafe file permissions', () => {
  const f = fixture();
  try {
    chmodSync(f.recoveryReportPath, 0o644);
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.match(report.checks.find((c) => c.code === 'recovery_preflight_report').error, /0600/);
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('result writer refuses to overwrite an existing evidence result', () => {
  const f = fixture();
  try {
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    const out = join(f.root, 'result.json');
    writeAnchorHostEvidenceValidation(report, out);
    assert.throws(() => writeAnchorHostEvidenceValidation(report, out), /EEXIST/);
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});


test('rejects a domain evidence file changed after it was signed and hash-pinned', () => {
  const f = fixture();
  try {
    writeFileSync(f.evidencePaths.storage, JSON.stringify({ tampered: true }), { mode: 0o600 });
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.equal(report.checks.find((c) => c.code === 'failure_domain_storage_attested').status, 'failed');
    assert.equal(report.acceptanceStatus, 'not_certified');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects a manifest when its signing key is absent from the external trust store', () => {
  const f = fixture();
  try {
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners.filter((item) => item.keyId !== 'manifest-key') });
    assert.equal(report.passed, false);
    assert.equal(report.checks.find((c) => c.code === 'manifest_signature').status, 'failed');
    assert.equal(report.trustLevel, 'untrusted');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects reuse of the same Ed25519 key for manifest authority and independent operator', () => {
  const f = fixture();
  try {
    f.trustedSigners[0].publicKeyPem = f.operatorKeys.publicKey.export({ type: 'spki', format: 'pem' });
    f.trustedSigners[0].roles = ['manifest-authority', 'independent-operator'];
    f.manifest = signed(f.manifest, 'manifest-key', f.operatorKeys.privateKey);
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.match(report.checks.find((c) => c.code === 'failure_domain_storage_attested').error, /different Ed25519 public keys/);
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects stale signed failure-domain evidence even when its hash and signature are refreshed', () => {
  const f = fixture();
  try {
    const evidencePath = f.evidencePaths.storage;
    const evidence = JSON.parse(readFileSync(evidencePath, 'utf8'));
    evidence.verifiedAt = new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString();
    const resigned = signed(evidence, 'operator-key', f.operatorKeys.privateKey);
    const bytes = Buffer.from(JSON.stringify(resigned));
    writeFileSync(evidencePath, bytes, { mode: 0o600 }); chmodSync(evidencePath, 0o600);
    f.manifest.failureDomains.storage.evidenceSha256 = digest(bytes);
    f.manifest = signed(f.manifest, 'manifest-key', f.manifestKeys.privateKey);
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.equal(report.checks.find((c) => c.code === 'failure_domain_storage_attested').status, 'failed');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});


test('rejects a stale manifest timestamp even when the manifest is correctly re-signed', () => {
  const f = fixture();
  try {
    f.manifest.generatedAt = new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString();
    f.manifest = signed(f.manifest, 'manifest-key', f.manifestKeys.privateKey);
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.equal(report.checks.find((c) => c.code === 'manifest_timestamp').status, 'failed');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('resolves relative preflight report paths from the manifest directory', () => {
  const f = fixture();
  try {
    f.manifest.hosts.source.reportPath = 'source-report.json';
    f.manifest.hosts.recovery.reportPath = 'recovery-report.json';
    f.manifest = signed(f.manifest, 'manifest-key', f.manifestKeys.privateKey);
    const manifestPath = join(f.root, 'acceptance-manifest.json');
    writeFileSync(manifestPath, JSON.stringify(f.manifest), { mode: 0o600 });
    chmodSync(manifestPath, 0o600);
    const report = validateAnchorHostEvidence({ manifest: f.manifest, manifestPath, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, true, JSON.stringify(report.checks));
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});

test('rejects stale preflight reports even when the digest and manifest signature are refreshed', () => {
  const f = fixture();
  try {
    const source = JSON.parse(readFileSync(f.sourceReportPath, 'utf8'));
    source.generatedAt = new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString();
    writeFileSync(f.sourceReportPath, JSON.stringify(source), { mode: 0o600 });
    chmodSync(f.sourceReportPath, 0o600);
    f.manifest.hosts.source.reportSha256 = digest(readFileSync(f.sourceReportPath));
    f.manifest = signed(f.manifest, 'manifest-key', f.manifestKeys.privateKey);
    const report = validateAnchorHostEvidence({ manifest: f.manifest, trustedSigners: f.trustedSigners });
    assert.equal(report.passed, false);
    assert.equal(report.checks.find((c) => c.code === 'source_preflight_report').status, 'failed');
  } finally { rmSync(f.root, { recursive: true, force: true }); }
});
