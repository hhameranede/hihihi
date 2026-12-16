# Provider Placement Options — Two-Host Acceptance (research snapshot: 16 December 2026)

**Status: RESEARCH ONLY / NO PROVIDERS SELECTED / NO PURCHASE OR PROVISIONING AUTHORIZED.**  
This document is an initial shortlist to help collect real host identities. Prices and free-tier availability can change; re-check provider checkout and terms before any purchase. It does not establish actual failure-domain independence.

## 1. Decision summary

A fully free, continuously available, three-failure-domain setup (Host A, Host B, independent Witness) is not established by the reviewed offers.

The lowest-friction candidate to investigate is:
- Host A: existing Oracle Cloud Always Free Ampere A1 allocation, only if the user's existing tenancy has eligible unused capacity and the target region is suitable.
- Host B: a separate provider such as UpCloud Starter, sized initially at 4 vCPU / 8 GB RAM.
- Witness: a third provider such as Scaleway Development DEV1-S, or a separately administered low-cost service after its actual terms and availability are checked.

Illustrative monthly provider cost for Host B + Witness:
- UpCloud Starter 4 vCPU / 8 GB: €20/month.
- Scaleway DEV1-S 2 vCPU / 2 GB: €6.55/month.
- Total: about €26.55/month before applicable taxes, excluding Oracle Always Free, backups, snapshots, storage extras, and any network-related costs.

This is a candidate for a small controlled acceptance environment, **not** a production recommendation. The exact workload capacity must be benchmarked. If a smaller witness is chosen, its failure must only reduce availability; it must never allow promotion without quorum.

## 2. Evidence-backed options

### Oracle Cloud Infrastructure — possible Host A

Official Always Free documentation lists:
- Up to 1,500 OCPU-hours and 9,000 GB-hours/month for Ampere A1, equivalent to 2 OCPUs and 12 GB RAM, usable as one VM or split across VMs within the allowance.
- Always Free compute instances must be created in the tenancy's home region.
- Capacity may be unavailable in the chosen home region.

Important limitations:
- Oracle requires a valid credit/debit card for identity verification; prepaid and virtual single-use cards are not accepted.
- One Oracle Free Trial or Always Free account per person; multiple free accounts are prohibited.
- Accounts idle for 30 days or more may be treated as abandoned and suspended/terminated.
- Always Free has no SLA and no Oracle Support ticket entitlement.

**Placement rule:** two VMs in one Oracle tenancy, even if placed in separate availability domains, do not establish provider/account failure-domain independence. Do not use a second Oracle VM as the independent Host B or Witness for this acceptance claim.

Official references:
- https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm
- https://www.oracle.com/cloud/free/faq/

### UpCloud — candidate Host B

Official Starter pricing currently lists:
- 4 vCPU / 8 GB / 40 GB standard SSD: €20/month.
- 2 vCPU / 4 GB / 30 GB standard SSD: €12/month.
- Included IPv4, 500 Mbit/s bandwidth for the 4-vCPU/8-GB plan, 99.99% SLA for Starter, hourly billing with a monthly cap, and zero-cost egress subject to its Fair Transfer Policy.
- Prices exclude applicable local taxes.

The 4-vCPU/8-GB option is the closer initial match to the previously used 4-vCPU/8-GB sandbox size. It remains an unbenchmarked candidate; it does not guarantee equivalent browser performance.

Official reference:
- https://upcloud.com/pricing/

### Scaleway — candidate independent Witness

Official Virtual Instances pricing lists Development shapes:
- DEV1-S: 2 vCPU / 2 GB / 200 Mbps, about €6.55/month.
- DEV1-M: 3 vCPU / 4 GB / 300 Mbps, about €14.74/month.
- Development instances are positioned for lightweight, non-critical workloads; the provider's comparison labels Development instances as having no SLA.
- Prices are before tax.

A DEV1-S could be enough for a lightweight quorum/witness process, but this must be measured. Because Development has no SLA, witness downtime must fail closed and prevent automatic promotion. A production-grade witness should be separately evaluated if availability requirements demand an SLA.

Official references:
- https://www.scaleway.com/en/pricing/virtual-instances/
- https://www.scaleway.com/en/choose-the-right-instance/

### Alternative Host B sizing

If 4 vCPU / 8 GB is unnecessary for the controlled test, UpCloud Starter 2 vCPU / 4 GB is listed at €12/month. Do not reduce below the measured minimum for the browser workload merely to reduce cost.

## 3. Candidate placement matrix

| Role | Candidate | Published resources | Published recurring price | Independence status |
|---|---|---:|---:|---|
| Host A | Existing OCI Always Free A1 | 2 OCPU / 12 GB total monthly free allowance | €0 within eligible allowance | Same tenancy/provider; no independent Host B claim |
| Host B | UpCloud Starter | 4 vCPU / 8 GB / 40 GB | €20/mo before tax | Different provider from OCI; account/site evidence still required |
| Witness | Scaleway DEV1-S | 2 vCPU / 2 GB | ~€6.55/mo before tax | Different provider from OCI and UpCloud; account/control-plane independence still must be evidenced |

Estimated Host B + Witness cost: **~€26.55/month before tax**, excluding optional backups and other charges. This estimate is based on public list prices, not a quote or verified checkout total.

## 4. What price/region pages do not prove

Before accepting a provider placement, obtain and independently review:
1. Contracting legal entity, provider account/tenant, and billing owner.
2. Actual selected region/site and physical failure-domain description.
3. Administration and identity-control separation.
4. Storage service/control-plane separation and how provider-side fencing rejects stale epochs.
5. Network provider, routing, firewall, and management-plane independence.
6. Whether A/B/Witness share a parent cloud, reseller, MSP, account, or identity authority.
7. Current price at checkout, taxes, IPv4, backups, snapshots, data transfer, and cancellation terms.
8. Provider acceptable-use terms for the intended private control-plane and browser workload.
9. Support/SLA terms for the exact plan and region.
10. Evidence that the provider can hard-fence compute, storage, and external side effects before any writer promotion.

Different brand names or cloud regions alone are not enough. Two services resold by the same underlying infrastructure provider may share a failure domain.

## 5. Explicit non-decisions

This research does **not**:
- select or purchase a provider plan;
- create a new account or ask the user to create multiple Oracle free accounts;
- consume trial credits or attach a payment method;
- provision VMs, volumes, networks, firewalls, IPs, or certificates;
- transfer data or install the Browser Pool package;
- open a public or private listener, change egress, or connect to an existing InstaBox machine;
- approve a failover drill, production workload, or DR certification.

## 6. Next evidence request

The next useful input is not a new cloud account. It is a read-only inventory of any already-owned/available host resources:
- Existing Oracle tenancy home region and currently provisioned A1/E2 shapes, resource allocation, and availability-domain labels (redact tenancy IDs and all secrets).
- Whether an independent UpCloud or Scaleway account already exists, and its actual region/plan if provisioned.
- Any already-available third-party witness host.

Do not send API keys, private keys, passwords, full account identifiers, or unredacted billing details. If no independent provider account exists, pause at the shortlist; no account creation or paid purchase is authorized by this document.

## 7. Sources and checked facts

- Oracle Always Free A1 allowance and home-region requirement: Oracle documentation, https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm
- Oracle eligibility, one-account rule, card verification, inactivity, and no-SLA/support conditions: Oracle Free Tier FAQ, https://www.oracle.com/cloud/free/faq/
- UpCloud Starter resources, prices, IPv4, SLA, billing and egress terms: https://upcloud.com/pricing/
- Scaleway Development instance sizes and pricing: https://www.scaleway.com/en/pricing/virtual-instances/ and https://www.scaleway.com/en/choose-the-right-instance/

**Conclusion:** use existing OCI only as a possible Host A; evaluate UpCloud as Host B and Scaleway as Witness. Do not mark any placement EVIDENCED until real account, region, operator, network, storage, and provider-fencing evidence has been collected and independently reviewed.
