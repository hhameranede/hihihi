## Signed host-pair evidence and private anchor listener hardening candidate

The v0.42.0 hardening candidate uses evidence manifest schemaVersion 2. The manifest must be signed with Ed25519 by a key in an external trust store carrying the `manifest-authority` role. Each of the five failure-domain evidence files must be a regular non-symlink 0600-or-stricter file, SHA-256 pinned by the manifest, and separately signed by a trusted `independent-operator` key. The validator checks the signed evidence's domain, run ID, host labels, role, timestamp and non-empty observations. The CLI requires `DR_ANCHOR_EVIDENCE_TRUST_FILE` for v2 manifests; protect and distribute this trust store independently.

Signatures authenticate the signer and exact bytes, not the truth of an observation. A signed statement cannot prove physical independence by itself. The result therefore remains `acceptanceStatus: not_certified` and does not assert DR certification.

The remote anchor remains loopback-only by default. A private bind is possible only on a specific RFC1918/ULA address with explicit acknowledgement and an exact peer-address allowlist; wildcard/public binds remain rejected. The allowlist checks the direct socket peer, not forwarded headers. External firewall/private-routing controls and real two-host acceptance remain mandatory and have not been exercised in CI.
