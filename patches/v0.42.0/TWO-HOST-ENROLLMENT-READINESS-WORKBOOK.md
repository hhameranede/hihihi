# Two-Host Enrollment & Readiness Workbook — Browser Pool Remote Anchor

**Status:** DOCUMENTATION ONLY — NOT AUTHORIZATION TO CONNECT TO HOSTS, INSTALL SOFTWARE, OPEN PORTS, CREATE CREDENTIALS, TRANSFER DATA, PROMOTE A WRITER, OR DEPLOY.  
**Repository baseline:** `main` commit `c4bbfcb683550e235b9145842cf5520f04c0f2c1`.  
**Related protocol:** `patches/v0.42.0/TWO-HOST-ACCEPTANCE-PLAN.md`.  
**Certification:** completing this workbook is not DR certification.

## 1. Purpose and boundaries

This workbook converts the existing two-host acceptance plan into an evidence-first enrollment gate. It collects the facts needed to decide whether a real isolated acceptance drill can be scheduled.

It does not:
- provision or configure Host A, Host B, a witness, storage, networking, or a provider;
- install packages, start services, bind Remote Anchor, open firewall rules, or alter outbound policy;
- create, distribute, rotate, or revoke secrets, certificates, or signing keys;
- copy production data, run a failover, promote a writer, or perform a restore;
- change InstaBox, ExportFlow Production, DNS, repository settings, or account permissions.

Do not put private keys, tokens, passwords, raw customer data, or unredacted sensitive network topology in this repository or in a public PR. Keep detailed evidence in a separately access-controlled location.

## 2. Enrollment status

Use only these states:
- `UNKNOWN`: not yet evidenced.
- `REQUESTED`: operator has been asked for evidence; not received.
- `EVIDENCED`: source evidence received and checked.
- `REJECTED`: evidence conflicts, is stale, incomplete, or fails validation.
- `NOT_APPLICABLE`: only with a written reason approved by the acceptance owner.

A gate is not passed because a field was filled in. Record an evidence reference, collection time, collector, reviewer, and validation result.

## 3. Host identity records

Create one record for each host. Do not use labels or different directories as proof of physical or administrative independence.

### Host A

| Field | Value |
|---|---|
| Enrollment state | UNKNOWN |
| Stable host identifier (non-secret) | |
| Provider and account/tenant reference | |
| Region / site / availability zone | |
| Independent failure-domain statement reference | |
| Administrative owner / operator role | |
| OS and version | |
| Kernel version / architecture | |
| CPU / memory / storage capacity | |
| Runtime version required by the reviewed package | |
| Package version and SHA-256 | |
| Storage service / volume identity reference | |
| Network segment / private interface reference | |
| Clock source and measured offset | |
| Preflight evidence reference | |
| Independent reviewer and review time | |

### Host B

| Field | Value |
|---|---|
| Enrollment state | UNKNOWN |
| Stable host identifier (non-secret) | |
| Provider and account/tenant reference | |
| Region / site / availability zone | |
| Independent failure-domain statement reference | |
| Administrative owner / operator role | |
| OS and version | |
| Kernel version / architecture | |
| CPU / memory / storage capacity | |
| Runtime version required by the reviewed package | |
| Package version and SHA-256 | |
| Storage service / volume identity reference | |
| Network segment / private interface reference | |
| Clock source and measured offset | |
| Preflight evidence reference | |
| Independent reviewer and review time | |

### Independence review

The independent operator must separately attest whether A and B differ across each required failure domain. Attach source evidence; do not infer independence from provider labels alone.

| Failure domain | Host A evidence ref | Host B evidence ref | Independent comparison | Status |
|---|---|---|---|---|
| Administration / control plane | | | | UNKNOWN |
| Storage system / control plane | | | | UNKNOWN |
| Power / physical site | | | | UNKNOWN |
| Network / routing / edge | | | | UNKNOWN |
| Provider / account / failure domain | | | | UNKNOWN |

If a domain is shared, unknown, or only asserted without independent evidence, mark the gate REJECTED or UNKNOWN. Do not proceed to automatic failover design on an assumption of independence.

## 4. Witness and quorum member

| Field | Value |
|---|---|
| Enrollment state | UNKNOWN |
| Stable identity and operator | |
| Provider / account / failure domain | |
| Independence from both A and B evidence ref | |
| Quorum protocol / version | |
| Network path and peer identity reference | |
| Failure and recovery test evidence ref | |
| Independent reviewer | |

Without a third independently operated witness/quorum member, the drill is **manual-only**. Loss of quorum must never trigger automatic promotion.

## 5. Security and connectivity prerequisites

No connectivity is authorized by filling in this section. These are evidence requests for a later separately approved change window.

- [ ] Private control-plane route design reviewed; browser egress is separate.
- [ ] Default-deny ingress and egress policy documented with readback evidence.
- [ ] Remote Anchor bind address is a specific private address; no wildcard or public listener.
- [ ] Exact peer allowlist and direct socket peer-identity enforcement reviewed.
- [ ] mTLS certificate identities are unique per host/client; trust roots have separate custodians.
- [ ] Certificate expiry, revocation, wrong-CA, wrong-fingerprint, and wrong-scope rejection evidence exists.
- [ ] Manifest Authority and Independent Operator use distinct Ed25519 public keys.
- [ ] Evidence trust store is delivered out-of-band and has a documented rotation/revocation procedure.
- [ ] Clock source and measured maximum skew satisfy the protocol's freshness constraints.
- [ ] Out-of-band operator communication and emergency stop authority are named.
- [ ] Firewall, route, listener, and peer-allowlist readbacks can be collected without disclosing credentials.

## 6. Read-only host preflight collection

The following commands are examples for a later approved evidence-collection window. They are informational only; do not execute them against any host until the owner authorizes access and the collection window.

Linux examples:
```sh
date -u
uname -a
hostnamectl
lscpu
free -h
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS
ip -brief address
ip route
ss -lntup
timedatectl status
node --version
npm --version
```

These commands can reveal hostnames, addresses, device names, usernames, and topology. Keep raw output in restricted evidence storage; redact public summaries. Do not publish it in GitHub issues or PRs.

Preflight evidence must include:
- collection timestamp in UTC and clock uncertainty;
- host identity and collector identity;
- command/tool version and exit status;
- unmodified raw evidence digest;
- reviewer and validation outcome.

A preflight report is not a failure-domain attestation and does not prove the host is independent.

## 7. Evidence bundle manifest template

Use a fresh unique run ID for each actual drill. Do not reuse old reports or fabricate evidence to complete this template.

| Evidence item | Required signer / role | Evidence reference | SHA-256 | Collected UTC | Freshness / validation |
|---|---|---|---|---|---|
| Host A preflight | Host operator A | | | | UNKNOWN |
| Host B preflight | Host operator B | | | | UNKNOWN |
| Administration separation | Independent operator | | | | UNKNOWN |
| Storage separation | Independent operator | | | | UNKNOWN |
| Power/site separation | Independent operator | | | | UNKNOWN |
| Network separation | Independent operator | | | | UNKNOWN |
| Provider separation | Independent operator | | | | UNKNOWN |
| Witness/quorum evidence | Witness operator | | | | UNKNOWN |
| Private network/firewall readback | Network operator | | | | UNKNOWN |
| mTLS and peer allowlist readback | Security operator | | | | UNKNOWN |
| Compute/process fence readback | Independent operator | | | | UNKNOWN |
| Storage fence readback | Storage/provider operator | | | | UNKNOWN |
| External side-effect fence readback | Provider/operator | | | | UNKNOWN |
| Backup/restore evidence | Independent operator | | | | UNKNOWN |
| External write ledger | Independent probe/operator | | | | UNKNOWN |
| RPO/RTO calculation | Independent reviewer | | | | UNKNOWN |

All signed documents must bind to the same run ID, exact host labels, roles, and timestamps. Follow the v0.42.0 validator schema and freshness rules. The validation result must remain `not_certified` until the separate certification process has independently reviewed the complete real-world evidence.

## 8. Change-window request template

A later request for a real drill must specify and separately approve each requested action. No approval is implied by this workbook.

| Item | Proposed value |
|---|---|
| Acceptance owner | |
| Window start/end (UTC) | |
| Host A / Host B identifiers | |
| Witness identifier | |
| Approved operator identities | |
| Exact package version and SHA-256 | |
| Exact network changes (if any) | |
| Exact credentials/certificates to be provisioned (never include values here) | |
| Storage/provider fencing method | |
| Backup source and fresh restore target | |
| Expected test writes / maximum load | |
| Stop conditions and stop authority | |
| Rollback / recovery owner | |
| Evidence storage location and access controls | |
| Explicit approval reference for each change | |

A request must not bundle unrelated changes. Network access, credential provisioning, software installation, data transfer, writer promotion, and Production access are separate approval gates.

## 9. Go / no-go decision

**NO-GO** while any of these are true:
- A/B independence is unknown or unsupported in any required failure domain;
- witness/quorum is absent for a proposed automatic failover;
- private routing, peer identity, mTLS, or trust roots are not independently verified;
- clock uncertainty or evidence freshness fails;
- compute, storage, or external-side-effect fencing cannot be positively verified;
- backup/restore has not been proven on a fresh empty target;
- independent write ledger or stop authority is missing;
- any operator proposes to infer success from local simulation, CI, labels, or a signed assertion alone.

**GO** means only that the specifically scoped acceptance window may begin after all required owners approve its exact changes. It does not authorize Production use or issue DR certification.

## 10. Current verified baseline and unresolved facts

Verified repository evidence:
- PR #3 is merged; current `main` commit is `c4bbfcb683550e235b9145842cf5520f04c0f2c1`.
- Post-merge v0.41 CI passed: 128/128 tests, 4/4 endurance, syntax/source checks, zero production dependency vulnerabilities.
- Post-merge v0.42 CI passed: 157/157 tests, 4/4 endurance, syntax checks, zero production dependency vulnerabilities.
- The v0.42 candidate artifact was generated by CI; it is a review artifact, not a deployed host package or DR certification.

Not yet evidenced:
- actual independent Host A and Host B identities/failure domains;
- an independently operated witness;
- live private control-plane connectivity and mTLS;
- provider-enforced compute, storage, and external-side-effect fencing;
- real backup/restore between independent hosts;
- measured RPO/RTO and repeated failover/failback results.

**Current acceptance status: NOT READY / NOT CERTIFIED.** No host access, network change, installation, secret handling, data transfer, failover, Production change, or deployment has been performed by this workbook.
