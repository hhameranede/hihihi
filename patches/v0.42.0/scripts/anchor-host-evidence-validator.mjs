import { readFileSync, lstatSync } from 'node:fs';
import { resolve } from 'node:path';
import { validateAnchorHostEvidence, writeAnchorHostEvidenceValidation } from '../src/anchor-host-evidence-validator.mjs';

try {
  const manifestPath = process.argv[2];
  if (!manifestPath) throw new Error('usage: node scripts/anchor-host-evidence-validator.mjs <manifest.json> [result.json]');
  const absoluteManifest = resolve(manifestPath);
  const manifestStat = lstatSync(absoluteManifest);
  if (!manifestStat.isFile() || manifestStat.isSymbolicLink() || (manifestStat.mode & 0o077) !== 0) throw new Error('manifest must be a regular non-symlink file with 0600-or-stricter permissions');
  const manifest = JSON.parse(readFileSync(absoluteManifest, 'utf8'));
  let trustedSigners = [];
  if (manifest.schemaVersion === 2) {
    const trustPath = process.env.DR_ANCHOR_EVIDENCE_TRUST_FILE;
    if (!trustPath) throw new Error('DR_ANCHOR_EVIDENCE_TRUST_FILE is required for signed schemaVersion 2 manifests');
    const trustStat = lstatSync(trustPath);
    if (!trustStat.isFile() || trustStat.isSymbolicLink() || (trustStat.mode & 0o077) !== 0) throw new Error('trust store must be a regular non-symlink file with 0600-or-stricter permissions');
    const trustStore = JSON.parse(readFileSync(trustPath, 'utf8'));
    if (trustStore.schemaVersion !== 1 || trustStore.kind !== 'anchor-evidence-trust-store' || !Array.isArray(trustStore.signers)) throw new Error('invalid anchor evidence trust store');
    trustedSigners = trustStore.signers;
  }
  const report = validateAnchorHostEvidence({ manifest, manifestPath: absoluteManifest, trustedSigners });
  const saved = process.argv[3] ? writeAnchorHostEvidenceValidation(report, process.argv[3]) : null;
  process.stdout.write(`${JSON.stringify({ ...report, reportFile: saved }, null, 2)}\n`);
  if (!report.passed) process.exitCode = 2;
} catch (error) {
  process.stderr.write(`${JSON.stringify({ error: 'ANCHOR_HOST_EVIDENCE_VALIDATION_FAILED', message: error.message })}\n`);
  process.exitCode = 1;
}
