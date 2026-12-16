# Two-Host Acceptance Plan — Browser Pool Remote Anchor

**Status:** PLAN ONLY — NOT AUTHORIZATION TO CONNECT, PROMOTE, FAIL OVER, OR DEPLOY  
**Target:** isolated acceptance environment, never Production by default  
**Certification:** this plan cannot itself issue DR certification

## 1. Entry gates

Do not start the drill until every item is evidenced and independently reviewed:

- [ ] Host A and Host B are separate physical/virtual hosts in independently administered failure domains.
- [ ] Administration, storage, power, network, and provider separation are documented by an independent operator. Labels and different filesystem paths are insufficient.
- [ ] Both hosts run the same reviewed package version and supported runtime; package/archive SHA-256 is recorded.
- [ ] A third independently operated witness/quorum member is available for automatic failover. Without it, failover is manual-only and must stop on ambiguous ownership.
- [ ] A tested backup/restore path exists, with encryption keys/passphrases held separately from the backup and target hosts.
- [ ] Private routing and host firewalls default-deny all unneeded ingress/egress. Remote Anchor is reachable only on the intended private interface and exact peer allowlist.
- [ ] mTLS identities are unique per host/client, certificate trust roots are independently protected, and rotation/revocation has been tested.
- [ ] Evidence trust store is distributed out-of-band. Manifest Authority and Independent Operator keys are different Ed25519 public keys.
- [ ] Clock synchronization and maximum skew are measured. Evidence is generated during the drill and must pass the 24-hour freshness window.
- [ ] Operators, stop conditions, rollback authority, and an out-of-band communication path are named before the window.

Any missing item means **NO-GO**.

## 2. Safety invariants

These invariants apply to every phase:

1. At most one writer may hold the current fencing epoch.
2. Epochs only increase. Never restore or reuse a lower epoch.
3. A timeout, missed heartbeat, expired lease, or unreachable Host A is not proof that Host A is fenced.
4. No quorum means no automatic promotion.
5. Host B must not write until Host A is positively fenced at compute/process, storage, and external side-effect boundaries.
6. Storage must reject stale epochs. If it cannot, automatic failover is prohibited unless the provider supplies an independently verifiable hard fence.
7. Ambiguous ownership, uncertain clocks, failed evidence, or partial fencing means stop writes and enter `RECOVERY_REQUIRED`.
8. Restore only to a fresh, empty target. Never overwrite a live database or reuse the source data directory.
9. Every test write has a unique sequence/request ID and is independently recorded outside both hosts.
10. Stop immediately on evidence of two writers, stale-epoch acceptance, missing audit records, or unverified fencing.

## 3. Acceptance sequence

### A. Baseline and evidence capture

- Record package version, commit, archive SHA-256, runtime/OS versions, host labels, provider identifiers, storage identifiers, and network path identifiers.
- Run the host preflight independently on A and B; write reports to protected 0600 files.
- Have the independent operator verify and sign each failure-domain statement separately.
- Generate a fresh run ID; sign the manifest with the Manifest Authority key.
- Validate the manifest offline using the protected trust store. Require every check to pass and retain the result as `not_certified`.

### B. Private control-plane connectivity

- Verify the listener binds only to the intended private address; verify no wildcard/public listener exists.
- From each authorized peer, verify mTLS and exact peer allowlisting.
- From an unlisted private peer and a public/non-private source, verify connection/API rejection.
- Confirm forwarded headers cannot alter peer identity.
- Verify revoked, expired, wrong-CA, wrong-fingerprint, and wrong-scope clients are rejected.
- Capture firewall/routing readbacks and listener/socket evidence. Do not expose credentials or private keys in logs.

### C. Monotonic anchor and fencing

- Provision the anchor once and record epoch 0.
- Advance through a controlled sequence of unique epochs while only A is the authorized writer.
- Attempt stale, duplicate, skipped, and concurrent compare-and-swap requests; verify stale/duplicate operations cannot lower or fork the epoch.
- Simulate loss of witness/quorum. Verify no automatic promotion occurs.
- Begin a controlled failover only after an independently approved fence operation:
  - terminate/fence A's writer process or compute identity;
  - fence A's storage credentials/attachment or enforce storage-side epoch rejection;
  - fence A's external side-effect credentials/endpoints;
  - collect independent read-back evidence for all three boundaries.
- If any boundary cannot be positively verified, abort and keep B read-only/unowned.
- Only after quorum and all fence readbacks pass may B acquire the next higher epoch.
- Attempt writes from A using its stale epoch and credentials; every boundary must reject them.

### D. Backup transfer and restore

- Create a consistent encrypted backup from the accepted A state.
- Verify the backup manifest, ciphertext digest, version identity, and encryption metadata before transfer.
- Transfer through the approved private channel; do not place passphrases or private keys beside the backup.
- Restore to a new empty B target. Verify database integrity, row counts, audit continuity, and the last independently observed committed sequence.
- Prove restore refuses wrong passphrase, modified manifest/ciphertext, an occupied target, and version substitution.
- Never overwrite A or a non-empty B destination.

### E. RPO/RTO measurement

- An independent probe writes numbered records at a declared interval and records commit acknowledgements outside A/B.
- RPO = highest independently acknowledged sequence absent after B restore; report the exact sequence gap and elapsed time.
- RTO = elapsed time from the declared incident start to B's first verified successful write under the new epoch.
- Record measurement method, clock source, uncertainty, test load, and every excluded interval.
- Do not claim zero RPO or a target RTO unless the measurements prove it across repeated runs.

### F. Recovery and failback

- Keep A fenced while B owns the new epoch.
- Rebuild A from a fresh verified restore; do not reattach stale writable storage.
- Reintroduce A as read-only, synchronize, and verify its observed epoch is not ahead of or behind the authoritative state.
- Failback is a new controlled fencing/promotion operation with another higher epoch; never simply restart A as writer.
- Revoke temporary credentials, close temporary access, and verify firewall/listener state after the drill.

## 4. Required evidence package

Store a tamper-evident, access-controlled evidence bundle containing:

- A/B preflight reports and archive/runtime hashes.
- Five separately signed failure-domain attestations.
- Signed manifest and external trust-store key IDs/fingerprints (never private keys).
- Network/firewall/listener/mTLS allowlist readbacks.
- Witness/quorum decisions and monotonic epoch transition log.
- Compute, storage, and external-side-effect fencing commands/results and independent readbacks.
- Stale-writer rejection evidence from each enforcement boundary.
- Backup, transfer, restore, integrity, and negative-control results.
- Independent write ledger and measured RPO/RTO calculations.
- Incident timeline, operator approvals, deviations, stop events, and cleanup readbacks.

Evidence must be generated during the actual run, signed by the appropriate independent roles, and validated while fresh. Do not fabricate evidence to satisfy a checklist.

## 5. Pass / fail decision

**Pass for a specific acceptance run** only if every entry gate, invariant, phase, and evidence requirement passes with no unexplained deviation.

**Fail / stop** on any missing quorum, ambiguous ownership, stale-epoch acceptance, unverified fence, evidence signature/freshness failure, unexpected public listener, unauthorized peer acceptance, data-integrity mismatch, or missing independently acknowledged write.

A successful test run is not automatic DR certification. Certification requires a separately reviewed decision based on repeated independent-host results, provider/failure-domain evidence, measured RPO/RTO, operational controls, and the approved certification policy.

## 6. Explicit non-actions in this PR

This plan does not provision hosts, configure providers, open firewall ports, create secrets, change DNS, bind a public/private listener, transfer production data, promote Host B, change InstaBox, or touch ExportFlow Production. Those actions require a separate scoped request and explicit approval.
