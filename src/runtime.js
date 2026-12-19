import { AuditLog } from "./audit-log.js";
import { generateAgentKeyPair, publicIdentity, randomId, sha256Canonical, signCanonical, verifyCanonical } from "./crypto.js";
import { RevocationRegistry } from "./revocation.js";

const SCOPE_PATTERN = /^[a-z][a-z0-9_-]{1,31}:[a-z][a-z0-9:_-]{0,47}$/;
const CLAIM_KEYS = [
  "v", "id", "issuer", "subject", "audience", "scopes", "issuedAt",
  "notBefore", "expiresAt", "nonce", "keyId", "parentId", "parentHash",
  "depth", "allowDelegation"
];

function fail(reason, detail) {
  return { valid: false, reason, detail: detail ?? null };
}

function isSubset(candidate, allowed) {
  const set = new Set(allowed);
  return candidate.every((scope) => set.has(scope));
}

function sameKeys(value, expected) {
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  return actual.length === wanted.length && actual.every((key, index) => key === wanted[index]);
}

function validateScopes(scopes) {
  if (!Array.isArray(scopes) || scopes.length < 1 || scopes.length > 32) {
    throw new TypeError("Delegations require between 1 and 32 explicit scopes.");
  }
  const unique = [...new Set(scopes)];
  if (unique.length !== scopes.length || unique.some((scope) => typeof scope !== "string" || !SCOPE_PATTERN.test(scope) || scope.includes("*"))) {
    throw new TypeError("Scopes must be unique, explicit names such as catalog:read; wildcards are rejected.");
  }
  return [...unique].sort();
}

function validateClaimsShape(claims) {
  if (!claims || typeof claims !== "object" || Array.isArray(claims) || !sameKeys(claims, CLAIM_KEYS)) {
    return false;
  }
  const scopesAreUniqueAndSorted =
    Array.isArray(claims.scopes) &&
    new Set(claims.scopes).size === claims.scopes.length &&
    claims.scopes.every((scope, index) => index === 0 || claims.scopes[index - 1] < scope);
  return (
    claims.v === 1 &&
    typeof claims.id === "string" && claims.id.length > 0 &&
    typeof claims.issuer === "string" && claims.issuer.length > 0 &&
    typeof claims.subject === "string" && claims.subject.length > 0 &&
    typeof claims.audience === "string" && claims.audience.length > 0 &&
    scopesAreUniqueAndSorted &&
    claims.scopes.length > 0 &&
    claims.scopes.every((scope) => typeof scope === "string" && SCOPE_PATTERN.test(scope) && !scope.includes("*")) &&
    Number.isSafeInteger(claims.issuedAt) &&
    Number.isSafeInteger(claims.notBefore) &&
    Number.isSafeInteger(claims.expiresAt) &&
    claims.expiresAt > claims.notBefore &&
    typeof claims.nonce === "string" && claims.nonce.length > 0 &&
    typeof claims.keyId === "string" && claims.keyId.length > 0 &&
    (claims.parentId === null || (typeof claims.parentId === "string" && claims.parentId.length > 0)) &&
    (claims.parentHash === null || (typeof claims.parentHash === "string" && claims.parentHash.length > 0)) &&
    Number.isSafeInteger(claims.depth) &&
    claims.depth >= 0 &&
    typeof claims.allowDelegation === "boolean"
  );
}

export class TrustBridgeRuntime {
  constructor({
    cryptoApi = globalThis.crypto,
    clock = () => Date.now(),
    maxLifetimeMs = 15 * 60 * 1000,
    maxDelegationDepth = 4
  } = {}) {
    if (!cryptoApi || !cryptoApi.subtle) throw new Error("Web Crypto is required.");
    if (!Number.isSafeInteger(maxLifetimeMs) || maxLifetimeMs < 1) throw new TypeError("maxLifetimeMs must be a positive safe integer.");
    if (!Number.isSafeInteger(maxDelegationDepth) || maxDelegationDepth < 0) throw new TypeError("maxDelegationDepth must be a non-negative safe integer.");
    this.cryptoApi = cryptoApi;
    this.clock = clock;
    this.maxLifetimeMs = maxLifetimeMs;
    this.maxDelegationDepth = maxDelegationDepth;
    this.identities = new Map();
    this.issued = new Map();
    this.revocations = new RevocationRegistry();
    this.audit = new AuditLog({ cryptoApi, clock });
  }

  async createIdentity(name) {
    if (typeof name !== "string" || name.trim().length < 2 || name.trim().length > 80) {
      throw new TypeError("Agent names must contain 2 to 80 characters.");
    }
    const keys = await generateAgentKeyPair(this.cryptoApi);
    const slug = name.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "agent";
    const id = "tb:agent:" + slug + ":" + keys.fingerprint.slice(0, 16);
    const identity = {
      id,
      name: name.trim(),
      keyId: "key-" + keys.fingerprint.slice(0, 12),
      algorithm: "ECDSA-P256-SHA256",
      fingerprint: keys.fingerprint,
      publicKeyJwk: keys.publicKeyJwk,
      publicKey: keys.publicKey,
      privateKey: keys.privateKey
    };
    this.identities.set(id, identity);
    await this.audit.append({
      type: "identity.created",
      actor: id,
      subject: id,
      objectHash: keys.fingerprint,
      details: { algorithm: identity.algorithm, keyId: identity.keyId }
    });
    return publicIdentity(identity);
  }

  getIdentity(identityId) {
    const identity = this.identities.get(identityId);
    return identity ? publicIdentity(identity) : null;
  }

  listIdentities() {
    return [...this.identities.values()].map(publicIdentity);
  }

  async issueDelegation({
    issuerId,
    subjectId,
    audience,
    scopes,
    expiresInMs = 5 * 60 * 1000,
    allowDelegation = false,
    parentChain = []
  }) {
    const issuer = this.identities.get(issuerId);
    const subject = this.identities.get(subjectId);
    if (!issuer || !subject || !this.identities.has(audience)) {
      throw new Error("Issuer, subject, and audience must be registered agent identities.");
    }
    if (issuerId === subjectId) throw new Error("Self-delegation is rejected.");
    if (typeof allowDelegation !== "boolean") throw new TypeError("allowDelegation must be an explicit boolean.");
    if (!Array.isArray(parentChain)) throw new TypeError("parentChain must be an array.");
    const grantedScopes = validateScopes(scopes);
    const now = this.clock();
    if (!Number.isSafeInteger(now)) throw new Error("Verifier clock must return a safe integer timestamp.");
    if (!Number.isSafeInteger(expiresInMs) || expiresInMs <= 0 || expiresInMs > this.maxLifetimeMs) {
      throw new Error("Requested delegation lifetime exceeds the configured maximum.");
    }

    let parent = null;
    let depth = 0;
    let expiresAt = now + expiresInMs;
    let parentHash = null;
    if (parentChain.length > 0) {
      const parentCheck = await this.#verifyDelegationChain(parentChain, {
        expectedAudience: audience,
        allowIntermediateSubject: true
      });
      if (!parentCheck.valid) throw new Error("Parent delegation chain is invalid: " + parentCheck.reason);
      parent = parentChain[parentChain.length - 1].claims;
      if (parent.subject !== issuerId) throw new Error("Delegator is not the holder of the parent delegation.");
      if (!parent.allowDelegation) throw new Error("Parent delegation does not permit sub-delegation.");
      if (!isSubset(grantedScopes, parent.scopes)) throw new Error("Delegated scope escalation rejected.");
      if (audience !== parent.audience) throw new Error("Sub-delegation cannot change the audience.");
      depth = parent.depth + 1;
      if (depth > this.maxDelegationDepth) throw new Error("Maximum delegation depth exceeded.");
      expiresAt = Math.min(expiresAt, parent.expiresAt);
      if (expiresAt <= now) throw new Error("Parent delegation expires before a child can be issued.");
      parentHash = await sha256Canonical(parentChain[parentChain.length - 1], this.cryptoApi);
    }

    const claims = {
      v: 1,
      id: randomId(this.cryptoApi, "tb-del"),
      issuer: issuerId,
      subject: subjectId,
      audience,
      scopes: grantedScopes,
      issuedAt: now,
      notBefore: now,
      expiresAt,
      nonce: randomId(this.cryptoApi, "tb-nonce"),
      keyId: issuer.keyId,
      parentId: parent ? parent.id : null,
      parentHash,
      depth,
      allowDelegation
    };
    const signature = await signCanonical(issuer.privateKey, claims, this.cryptoApi);
    const envelope = { claims, signature };
    this.issued.set(claims.id, envelope);
    this.revocations.register(claims.id, claims.parentId);
    await this.audit.append({
      type: "delegation.issued",
      actor: issuerId,
      subject: subjectId,
      objectHash: await sha256Canonical(envelope, this.cryptoApi),
      details: {
        delegationId: claims.id,
        audience,
        scopes: grantedScopes,
        parentId: claims.parentId,
        depth
      }
    });
    return envelope;
  }

  async verifyDelegationChain(chain, { expectedAudience, requiredScope = null } = {}) {
    return this.#verifyDelegationChain(chain, {
      expectedAudience,
      requiredScope,
      allowIntermediateSubject: false
    });
  }

  async #verifyDelegationChain(chain, {
    expectedAudience,
    requiredScope = null,
    allowIntermediateSubject = false
  } = {}) {
    const now = this.clock();
    if (!Number.isSafeInteger(now)) return fail("invalid_verifier_clock");
    if (!Array.isArray(chain) || chain.length < 1 || chain.length > this.maxDelegationDepth + 1) {
      return fail("invalid_chain_length");
    }
    let parentEnvelope = null;
    let parentClaims = null;
    for (let index = 0; index < chain.length; index += 1) {
      const envelope = chain[index];
      if (!envelope || typeof envelope !== "object" || !sameKeys(envelope, ["claims", "signature"]) || typeof envelope.signature !== "string") {
        return fail("invalid_envelope", { index });
      }
      const claims = envelope.claims;
      if (!validateClaimsShape(claims)) return fail("invalid_claims", { index });
      if (claims.depth !== index) return fail("depth_discontinuity", { index });
      if (claims.expiresAt - claims.issuedAt > this.maxLifetimeMs) return fail("maximum_lifetime_exceeded", { delegationId: claims.id });
      if (this.revocations.isRevoked(claims.id)) return fail("revoked", { delegationId: claims.id });
      if (now < claims.notBefore) return fail("not_yet_valid", { delegationId: claims.id });
      if (now >= claims.expiresAt) return fail("expired", { delegationId: claims.id });
      if (claims.issuedAt > now + 30_000 || claims.notBefore > claims.issuedAt) {
        return fail("invalid_time_claims", { delegationId: claims.id });
      }
      const issuer = this.identities.get(claims.issuer);
      if (!issuer || issuer.keyId !== claims.keyId) return fail("unknown_issuer_or_key", { delegationId: claims.id });
      if (!this.identities.has(claims.subject) || !this.identities.has(claims.audience)) {
        return fail("unknown_subject_or_audience", { delegationId: claims.id });
      }
      const validSignature = await verifyCanonical(issuer.publicKeyJwk, claims, envelope.signature, this.cryptoApi);
      if (!validSignature) return fail("invalid_signature", { delegationId: claims.id });

      if (index === 0) {
        if (claims.parentId !== null || claims.parentHash !== null || claims.depth !== 0) {
          return fail("invalid_root_delegation");
        }
      } else {
        if (!parentEnvelope || !parentClaims) return fail("missing_parent");
        if (claims.parentId !== parentClaims.id) return fail("parent_id_mismatch");
        const expectedParentHash = await sha256Canonical(parentEnvelope, this.cryptoApi);
        if (claims.parentHash !== expectedParentHash) return fail("parent_hash_mismatch");
        if (claims.issuer !== parentClaims.subject) return fail("delegation_holder_mismatch");
        if (!parentClaims.allowDelegation) return fail("subdelegation_not_permitted");
        if (!isSubset(claims.scopes, parentClaims.scopes)) return fail("scope_escalation");
        if (claims.audience !== parentClaims.audience) return fail("audience_changed");
        if (
          claims.issuedAt < parentClaims.issuedAt ||
          claims.notBefore < parentClaims.notBefore ||
          claims.expiresAt > parentClaims.expiresAt
        ) {
          return fail("child_validity_exceeds_parent");
        }
      }
      parentEnvelope = envelope;
      parentClaims = claims;
    }
    const leaf = chain[chain.length - 1].claims;
    if (expectedAudience && (leaf.audience !== expectedAudience || (!allowIntermediateSubject && leaf.subject !== expectedAudience))) {
      return fail("audience_mismatch");
    }
    if (requiredScope && !leaf.scopes.includes(requiredScope)) {
      return fail("scope_denied", { requiredScope });
    }
    return { valid: true, delegationId: leaf.id, subject: leaf.subject, audience: leaf.audience, scopes: [...leaf.scopes] };
  }

  async authorizeRequest(chain, { audience, scope, action } = {}) {
    if (!scope || !action || scope !== action) {
      const denied = fail("action_scope_mismatch");
      await this.audit.append({
        type: "authorization.denied",
        actor: audience ?? "unknown",
        subject: chain?.length ? chain[chain.length - 1]?.claims?.subject ?? null : null,
        details: { action: action ?? null, scope: scope ?? null, reason: denied.reason }
      });
      return { ...denied, authorized: false };
    }
    const decision = await this.verifyDelegationChain(chain, {
      expectedAudience: audience,
      requiredScope: scope
    });
    await this.audit.append({
      type: decision.valid ? "authorization.allowed" : "authorization.denied",
      actor: audience ?? "unknown",
      subject: chain?.length ? chain[chain.length - 1]?.claims?.subject ?? null : null,
      objectHash: chain?.length ? await sha256Canonical(chain, this.cryptoApi) : null,
      details: { action, scope, reason: decision.valid ? "in_scope" : decision.reason }
    });
    return decision.valid ? { ...decision, authorized: true, action } : { ...decision, authorized: false };
  }

  async revokeToken(tokenId, { actorId, reason = "operator_revocation" } = {}) {
    const envelope = this.issued.get(tokenId);
    if (!envelope) throw new Error("Unknown issued delegation.");
    if (envelope.claims.issuer !== actorId) throw new Error("Only the delegation issuer may revoke this grant in the MVP profile.");
    const revokedIds = this.revocations.revokeCascade(tokenId, {
      actor: actorId,
      reason,
      timestamp: this.clock()
    });
    await this.audit.append({
      type: "delegation.revoked",
      actor: actorId,
      subject: envelope.claims.subject,
      objectHash: await sha256Canonical(envelope, this.cryptoApi),
      details: { delegationId: tokenId, reason, cascadedTo: revokedIds }
    });
    return revokedIds;
  }

  async verifyAuditLog() {
    return this.audit.verify();
  }
}
