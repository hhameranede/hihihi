## Private-network remote anchor binding (hardening candidate)

The default remote-anchor service remains bound to loopback. A private-interface bind is an explicit opt-in and requires a specific RFC1918 IPv4 or IPv6 ULA bind address (never `0.0.0.0` or `::`), `DR_ANCHOR_PRIVATE_NETWORK_ACKNOWLEDGED=true`, and `DR_ANCHOR_ALLOWED_PEER_ADDRESSES` containing 1–64 exact RFC1918/ULA client addresses. The server checks the direct socket peer address and does not trust forwarded headers. Existing mTLS certificate pinning, bearer-token hashing, client permissions, anchor allowlists, rate limits and audit logging remain required.

Example environment shape (use addresses assigned by a private overlay/VPC; this is not a deployment recipe):

```sh
DR_ANCHOR_HOST=10.20.0.10
DR_ANCHOR_PRIVATE_NETWORK_ACKNOWLEDGED=true
DR_ANCHOR_ALLOWED_PEER_ADDRESSES=10.20.0.11,10.20.0.12
```

This application-layer guard is not a substitute for host firewall rules, security groups, private routing, certificate lifecycle, independent administration or provider controls. Do not bind a public interface. CI does not bind a real private interface or prove WAN/independent-host acceptance.
\nSigned manifest and host/domain evidence timestamps must be no older than 24 hours and no more than 5 minutes in the future. The manifest-authority and independent-operator trust entries must resolve to different Ed25519 public keys; aliasing one public key under multiple key IDs does not satisfy separation.\n