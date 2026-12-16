import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { readFileSync, lstatSync, realpathSync, writeFileSync, chmodSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const SHA256 = /^[a-f0-9]{64}$/;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{2,95}$/;
const FAILURE_DOMAINS = ['administration', 'storage', 'power', 'network', 'provider'];
const MAX_EVIDENCE_AGE_MS = 24 * 60 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
function isFreshTimestamp(value, now = Date.now()) {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && timestamp >= now - MAX_EVIDENCE_AGE_MS && timestamp <= now + MAX_FUTURE_SKEW_MS;
}

function fail(code, details = {}) { return { code, status: 'failed', ...details }; }
function pass(code, details = {}) { return { code, status: 'passed', ...details }; }
function isPlainObject(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function sha256(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function canonicalize(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (isPlainObject(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
  if (typeof value === 'number' && !Number.isFinite(value)) throw new TypeError('signed JSON contains a non-finite number');
  return JSON.stringify(value);
}
function verifyTrustedSignature(value, trustedSigners, requiredRole) {
  const signature = value?.signature;
  if (!isPlainObject(signature) || signature.algorithm !== 'Ed25519' || typeof signature.keyId !== 'string'
    || !/^[A-Za-z0-9][A-Za-z0-9._-]{2,95}$/.test(signature.keyId)
    || typeof signature.value !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature.value)) return { ok: false, code: 'signature_missing_or_malformed' };
  const signer = Array.isArray(trustedSigners) ? trustedSigners.find((item) => item?.keyId === signature.keyId) : null;
  if (!signer || signer.revoked === true || !Array.isArray(signer.roles) || !signer.roles.includes(requiredRole) || typeof signer.publicKeyPem !== 'string') return { ok: false, code: 'signer_not_trusted_for_role', keyId: signature.keyId };
  try {
    const publicKey = createPublicKey(signer.publicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ed25519') return { ok: false, code: 'trusted_key_not_ed25519', keyId: signature.keyId };
    const signatureBytes = Buffer.from(signature.value, 'base64');
    if (signatureBytes.length !== 64 || signatureBytes.toString('base64') !== signature.value) return { ok: false, code: 'signature_encoding_invalid', keyId: signature.keyId };
    const unsigned = { ...value }; delete unsigned.signature;
    return verifySignature(null, Buffer.from(canonicalize(unsigned)), publicKey, signatureBytes)
      ? {
        ok: true,
        keyId: signature.keyId,
        keyFingerprint: createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
      }
      : { ok: false, code: 'signature_invalid', keyId: signature.keyId };
  } catch { return { ok: false, code: 'signature_verification_error', keyId: signature.keyId }; }
}

function readEvidenceFile(filename, label) {
  const absolute = resolve(filename);
  const stat = lstatSync(absolute);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`${label} must be a regular non-symlink file`);
  if ((stat.mode & 0o077) !== 0) throw new Error(`${label} must have 0600-or-stricter permissions`);
  const canonical = realpathSync(absolute);
  if (canonical !== absolute) throw new Error(`${label} path must not contain symlink components`);
  const bytes = readFileSync(absolute);
  return { absolute, bytes, json: JSON.parse(bytes.toString('utf8')) };
}

/** Validates a paired source/recovery preflight evidence manifest without contacting either host. */
export function validateAnchorHostEvidence({ manifest, manifestPath, trustedSigners } = {}) {
  if (!isPlainObject(manifest)) throw new TypeError('manifest must be a JSON object');
  const checks = [];
  checks.push(manifest.schemaVersion === 2 && manifest.kind === 'anchor-remote-host-acceptance-evidence'
    ? pass('manifest_schema') : fail('manifest_schema', { error: 'signed schemaVersion 2 manifest required' }));
  const manifestSignature = verifyTrustedSignature(manifest, trustedSigners, 'manifest-authority');
  checks.push(manifestSignature.ok ? pass('manifest_signature', { keyId: manifestSignature.keyId }) : fail('manifest_signature', { reason: manifestSignature.code }));
  checks.push(typeof manifest.runId === 'string' && SAFE_ID.test(manifest.runId) ? pass('run_id') : fail('run_id'));
  checks.push(isFreshTimestamp(manifest.generatedAt) ? pass('manifest_timestamp')
    : fail('manifest_timestamp', { error: 'manifest timestamp must be within the last 24 hours and no more than 5 minutes in the future' }));

  const loaded = {};
  for (const [role, expectedRole] of [['source', 'source'], ['recovery', 'recovery']]) {
    try {
      const entry = manifest.hosts?.[role];
      if (!isPlainObject(entry) || typeof entry.reportPath !== 'string' || !SHA256.test(entry.reportSha256 ?? '')) throw new Error(`${role} reportPath/reportSha256 is missing or malformed`);
      const reportPath = entry.reportPath.startsWith('/') ? resolve(entry.reportPath)
        : resolve(manifestPath ? dirname(resolve(manifestPath)) : process.cwd(), entry.reportPath);
      const file = readEvidenceFile(reportPath, `${role} preflight report`);
      const actualHash = sha256(file.bytes);
      const digestMatches = actualHash === entry.reportSha256;
      const report = file.json;
      const reportValid = report?.schemaVersion === 1
        && report?.kind === 'anchor-remote-host-preflight'
        && report?.role === expectedRole
        && report?.passed === true
        && typeof report?.hostLabel === 'string'
        && Array.isArray(report?.checks)
        && report.checks.length > 0
        && report.checks.every((item) => item?.status === 'passed')
        && isFreshTimestamp(report.generatedAt);
      loaded[role] = { file, report, actualHash };
      checks.push(digestMatches ? pass(`${role}_report_sha256`, { sha256: actualHash }) : fail(`${role}_report_sha256`, { expected: entry.reportSha256, actual: actualHash }));
      checks.push(reportValid ? pass(`${role}_preflight_report`, { hostLabel: report.hostLabel, generatedAt: report.generatedAt }) : fail(`${role}_preflight_report`));
    } catch (error) {
      checks.push(fail(`${role}_preflight_report`, { error: error.message }));
    }
  }

  if (loaded.source && loaded.recovery) {
    checks.push(loaded.source.report.hostLabel !== loaded.recovery.report.hostLabel
      ? pass('host_labels_distinct') : fail('host_labels_distinct'));
    checks.push(loaded.source.file.absolute !== loaded.recovery.file.absolute
      ? pass('report_files_distinct') : fail('report_files_distinct'));
    checks.push(loaded.source.report.dataDirectory !== loaded.recovery.report.dataDirectory
      ? pass('data_directories_distinct') : fail('data_directories_distinct'));
  }

  const domainAssertions = manifest.failureDomains;
  for (const domain of FAILURE_DOMAINS) {
    const item = domainAssertions?.[domain];
    try {
      if (!isPlainObject(item) || item.distinct !== true || typeof item.evidencePath !== 'string'
        || !SHA256.test(item.evidenceSha256 ?? '') || item.verifiedByRole !== 'independent-operator') throw new Error('signed evidencePath, evidenceSha256, distinct=true and independent-operator role are required');
      const evidencePath = item.evidencePath.startsWith('/') ? resolve(item.evidencePath) : resolve(manifestPath ? dirname(resolve(manifestPath)) : process.cwd(), item.evidencePath);
      const evidenceFile = readEvidenceFile(evidencePath, `${domain} failure-domain evidence`);
      const actualHash = sha256(evidenceFile.bytes);
      if (actualHash !== item.evidenceSha256) throw new Error('failure-domain evidence SHA-256 mismatch');
      const evidence = evidenceFile.json;
      const evidenceSignature = verifyTrustedSignature(evidence, trustedSigners, 'independent-operator');
      if (!evidenceSignature.ok) throw new Error(`failure-domain signature rejected: ${evidenceSignature.code}`);
      if (manifestSignature.ok && evidenceSignature.keyFingerprint === manifestSignature.keyFingerprint) {
        throw new Error('manifest-authority and independent-operator must use different Ed25519 public keys');
      }
      const validEvidence = evidence.schemaVersion === 1 && evidence.kind === 'anchor-failure-domain-evidence'
        && evidence.domain === domain && evidence.runId === manifest.runId
        && evidence.sourceHostLabel === loaded.source?.report?.hostLabel
        && evidence.recoveryHostLabel === loaded.recovery?.report?.hostLabel
        && evidence.distinct === true && evidence.verifiedByRole === 'independent-operator'
        && isFreshTimestamp(evidence.verifiedAt)
        && Array.isArray(evidence.observations) && evidence.observations.length > 0
        && evidence.observations.every((entry) => typeof entry === 'string' && entry.trim().length >= 8);
      checks.push(validEvidence ? pass(`failure_domain_${domain}_attested`, { evidenceSha256: actualHash, keyId: evidenceSignature.keyId })
        : fail(`failure_domain_${domain}_attested`, { error: 'signed evidence content does not match manifest, host pair or domain' }));
    } catch (error) { checks.push(fail(`failure_domain_${domain}_attested`, { error: error.message })); }
  }

  const allPassed = checks.every((item) => item.status === 'passed');
  const report = {
    schemaVersion: 1,
    kind: 'anchor-host-evidence-validation-result',
    runId: typeof manifest.runId === 'string' ? manifest.runId : null,
    generatedAt: new Date().toISOString(),
    passed: allPassed,
    status: allPassed ? 'preflight_evidence_validated' : 'evidence_rejected',
    acceptanceStatus: 'not_certified',
    trustLevel: manifest.schemaVersion === 2 && manifestSignature.ok ? 'signed_evidence_verified' : 'untrusted',
    checks,
    verifiedFacts: [
      'The two supplied preflight reports are readable and match their declared SHA-256 digests.',
      'The source and recovery reports declare different labels and data-directory paths.',
      'The manifest and five domain-evidence documents carry Ed25519 signatures from trusted role-specific keys.',
      'Failure-domain distinctions are operator attestations, not independently proven by this validator.',
    ],
    limitations: [
      'This validator is offline and does not contact either host.',
      'Different labels and paths do not prove distinct physical hosts or independent failure domains.',
      'Ed25519 signatures authenticate the configured signer and exact evidence bytes; they do not prove the truth of operator observations.',
      'Manifest, preflight and failure-domain evidence timestamps must be no older than 24 hours and no more than 5 minutes in the future.',
      'The external trust store must be protected and distributed independently of the manifest and evidence files.',
      'This result is not a backup-transfer, restore, failover, RPO/RTO, or production DR acceptance.',
    ],
  };
  if (manifestPath) report.manifestPath = resolve(manifestPath);
  return Object.freeze(report);
}

export function writeAnchorHostEvidenceValidation(report, filename) {
  if (!report || report.kind !== 'anchor-host-evidence-validation-result') throw new TypeError('invalid validation report');
  if (typeof filename !== 'string' || !filename.trim()) throw new TypeError('output filename is required');
  const path = resolve(filename);
  writeFileSync(path, `${JSON.stringify(report, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
  chmodSync(path, 0o600);
  return Object.freeze({ path, mode: '0600' });
}
