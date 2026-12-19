# TrustBridge — browser-native agent trust

TrustBridge is an open MVP foundation for agent identity, scoped delegation, cascading revocation, and verifiable evidence in the Agentic Web.

**Repository:** https://github.com/danielcarredano/trustbridge-agentic-web

## What is implemented

- **Agent identity:** per-session P-256 key pairs created with the browser Web Crypto API. Private keys are non-exportable and stay in memory.
- **Signed delegation:** ECDSA-SHA-256 signatures over deterministic canonical JSON, with issuer, subject, audience, explicit scopes, issue/validity times, key ID, nonce, and parent provenance.
- **Least-privilege chaining:** a child grant must be issued by the parent holder, explicitly permitted to sub-delegate, preserve the parent audience, narrow the scope set, and expire no later than its parent.
- **Verification:** signature, chain continuity, parent hash, issuer key, audience, subject, expiry, not-before, scope, and revocation checks.
- **Cascading revocation:** revoking a parent grant invalidates all registered descendant credentials.
- **Evidence:** an append-only in-memory audit log links events with SHA-256 hashes and detects event tampering.
- **Public agent documents:** `agent-manifest.json`, `agent-network.json`, and JSON Schemas under `schemas/`.
- **Adversarial tests:** tampered claims, expiry, audience mismatch, scope escalation, forbidden sub-delegation, revocation propagation, unsafe canonical JSON, and audit tampering.

## Run locally

Requires Node.js 20 or newer for the test and validation commands.

```bash
npm test
npm run validate
```

For the browser demo, serve this directory over HTTP on localhost (or deploy it over HTTPS):

```bash
python3 -m http.server 8080
```

Open http://localhost:8080 and select **Generate identities & run scenario**. The demo uses Web Crypto and requires a secure context; localhost and HTTPS qualify.

No build step or runtime dependency is required.

## Protocol flow

1. The buyer agent creates a signed root grant for the routing agent.
2. The root grant limits the intermediary to `catalog:read` and `quote:request`, binds the supplier audience, and permits one narrower delegation.
3. The routing agent signs a child grant to the supplier with only `catalog:read`.
4. The supplier-side check verifies each signature and chain link, then checks the exact audience, subject, lifetime, and requested scope.
5. An attempted `payment:approve` expansion is rejected before a child credential is issued.
6. The buyer revokes the root grant; the revocation registry cascades to the child, and a subsequent request is denied.
7. The demo exports an audit evidence document and verifies the event hash chain.

## Security model and scope

The design follows four principles: independent identity proof, multi-hop scope attenuation, explicit cascading revocation, and provenance-linked evidence. The code is an independent implementation in this repository; it does not import or modify another project.

This release is a **single-browser protocol demonstration**, not a production identity provider. The trusted identity registry, issued-token graph, revocation registry, and audit ledger are session-local. There is no remote key discovery, durable or distributed revocation, cross-origin transport, hardware-backed key custody, or cross-device trust synchronization yet. A production deployment needs an authenticated trust bootstrap, interoperable canonicalization/profile specification, durable revocation service, replay controls at the receiving service, origin binding, operational key lifecycle, and independent security review.

See [docs/architecture.md](docs/architecture.md) and [SECURITY.md](SECURITY.md).

## Project documents

- [Agent manifest](agent-manifest.json)
- [Agent network](agent-network.json)
- [Delegation schema](schemas/delegation.schema.json)
- [Manifest schema](schemas/agent-manifest.schema.json)
- [Network schema](schemas/agent-network.schema.json)
- [Architecture](docs/architecture.md)
- [Security policy](SECURITY.md)

## License

MIT. See [LICENSE](LICENSE).
