# TrustBridge architecture

## Components

- `src/crypto.js`: browser Web Crypto key generation, ECDSA signing and verification, base64url encoding, random identifiers, and SHA-256 canonical object hashing.
- `src/canonical-json.js`: deterministic JSON serialization for the signed MVP profile. It sorts object keys and rejects non-finite numbers, sparse arrays, accessors, unsupported prototypes, and dangerous property names.
- `src/runtime.js`: identity registry, delegation issuance, chain validation, scoped authorization, revocation, and audit events.
- `src/revocation.js`: parent/child token graph and descendant invalidation.
- `src/audit-log.js`: sequenced event records linked by SHA-256 hashes.
- `agent-manifest.json`: public runtime and security profile.
- `agent-network.json`: public buyer/router/supplier agent and delegation topology.
- `schemas/`: JSON Schemas for the manifest, network, and delegation envelope.

## Identity

Each agent receives a P-256 ECDSA key pair from `crypto.subtle.generateKey`. The private `CryptoKey` is non-exportable and remains in the JavaScript runtime's memory. The public key is represented as JWK. Its SHA-256 fingerprint forms part of the session-local agent identifier.

The browser demo's trust registry is created by the application itself for a controlled scenario. A production system must authenticate the initial binding between agent identifiers and public keys; accepting an arbitrary self-published key would not establish trustworthy identity.

## Delegation envelope

An envelope contains two members: `claims` and `signature`. The signature covers the complete canonical claims object. Claims bind:

- issuer, subject, and audience;
- a unique delegation ID and nonce;
- explicit, non-wildcard scopes;
- issuance, not-before, and expiry times;
- signing key ID;
- parent delegation ID and hash;
- chain depth and explicit sub-delegation permission.

The first grant is the root. Every child must name the exact parent, be issued by the parent holder, preserve the audience, request a subset of the parent's scopes, and expire no later than the parent. The verifier checks every signature and every parent link from root to leaf.

Canonical JSON here is a deliberately narrow implementation profile, not a claim of full RFC 8785 conformance. Interoperability work must freeze the canonicalization rules and publish cross-language test vectors before independent implementations rely on it.

## Authorization

The receiver supplies its expected audience and the exact requested scope. The demo additionally requires the requested action string to equal the checked scope, preventing the UI/action layer from checking one capability while executing another.

The verifier fails closed on malformed envelopes, unknown identities or keys, broken signatures, disconnected or reordered chains, parent-hash mismatch, unauthorized sub-delegation, widened scope, changed audience, overlong child validity, invalid time windows, expired credentials, and revocation.

## Revocation

The in-memory registry records parent-to-child relationships. Revoking a delegation walks all descendants and marks each one revoked. Verification checks each chain member, so a revoked ancestor invalidates a still-unexpired child.

A production service must make revocation state durable, authenticated, available to each relying party, and resistant to rollback and partition failures. This local registry demonstrates semantics only.

## Evidence

Each event includes a sequence number, timestamp, event type, actor, optional subject, optional object hash, details, and previous-event hash. The current event hash is SHA-256 over the canonical event payload. Verification recomputes the chain and detects edits, missing events, reordering, and broken links.

This provides tamper evidence inside the returned document; it does not, by itself, prove who exported the document or prevent an attacker with control of the live browser context from rewriting the entire log. Production evidence should be periodically anchored to an independently controlled transparency service or signed checkpoint.

## Demo scenario

1. Create buyer, router, and supplier identities.
2. Buyer grants router `catalog:read` and `quote:request`, with sub-delegation enabled.
3. Router grants supplier only `catalog:read`.
4. Verify and allow the in-scope action.
5. Attempt to add `payment:approve`; reject the child grant.
6. Revoke the buyer-to-router grant; invalidate the router-to-supplier descendant.
7. Deny a post-revocation request and export the evidence log.
