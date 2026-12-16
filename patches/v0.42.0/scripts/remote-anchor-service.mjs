import { readFileSync, lstatSync } from 'node:fs';
import { createRemoteAnchorService } from '../src/remote-anchor-service.mjs';

function readPrivateFile(name) {
  const filename = process.env[name];
  if (!filename) throw new Error(`${name} is required`);
  const stat = lstatSync(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0) throw new Error(`${name} must point to a regular non-symlink file with 0600-or-stricter permissions`);
  return readFileSync(filename);
}

const clientsFile = process.env.DR_ANCHOR_CLIENTS_FILE;
if (!clientsFile) throw new Error('DR_ANCHOR_CLIENTS_FILE is required');
const clientsStat = lstatSync(clientsFile);
if (!clientsStat.isFile() || clientsStat.isSymbolicLink() || (clientsStat.mode & 0o077) !== 0) throw new Error('DR_ANCHOR_CLIENTS_FILE must be a regular non-symlink file with 0600-or-stricter permissions');
const clients = JSON.parse(readFileSync(clientsFile, 'utf8'));
const service = createRemoteAnchorService({
  databasePath: process.env.DR_ANCHOR_DATABASE_FILE,
  key: readPrivateFile('DR_ANCHOR_SERVER_KEY_FILE'),
  cert: readPrivateFile('DR_ANCHOR_SERVER_CERT_FILE'),
  ca: readPrivateFile('DR_ANCHOR_CLIENT_CA_FILE'),
  clients,
  host: process.env.DR_ANCHOR_HOST || '127.0.0.1',
  port: process.env.DR_ANCHOR_PORT === undefined ? 8443 : Number(process.env.DR_ANCHOR_PORT),
  privateNetworkAcknowledged: process.env.DR_ANCHOR_PRIVATE_NETWORK_ACKNOWLEDGED === 'true',
  allowedPeerAddresses: (process.env.DR_ANCHOR_ALLOWED_PEER_ADDRESSES || '').split(',').map((value) => value.trim()).filter(Boolean),
});
const host = process.env.DR_ANCHOR_HOST || '127.0.0.1';
const port = process.env.DR_ANCHOR_PORT === undefined ? 8443 : Number(process.env.DR_ANCHOR_PORT);
service.server.listen(port, host, () => process.stdout.write(`Remote anchor service listening on ${host}:${service.server.address().port}\n`));
function shutdown() { service.server.close(() => { service.closeDatabase(); process.exit(0); }); }
process.once('SIGINT', shutdown); process.once('SIGTERM', shutdown);
