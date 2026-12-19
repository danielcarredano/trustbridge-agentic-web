import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { canonicalize } from "../src/canonical-json.js";
import { signCanonical } from "../src/crypto.js";
import { TrustBridgeRuntime } from "../src/runtime.js";

async function createWorld() {
  const state = { now: 1_700_000_000_000 };
  const runtime = new TrustBridgeRuntime({
    cryptoApi: webcrypto,
    clock: () => state.now,
    maxLifetimeMs: 10 * 60 * 1000,
    maxDelegationDepth: 4
  });
  const buyer = await runtime.createIdentity("Buyer Agent");
  const router = await runtime.createIdentity("Routing Agent");
  const supplier = await runtime.createIdentity("Supplier Agent");
  const root = await runtime.issueDelegation({
    issuerId: buyer.id,
    subjectId: router.id,
    audience: supplier.id,
    scopes: ["catalog:read", "quote:request"],
    expiresInMs: 4 * 60 * 1000,
    allowDelegation: true
  });
  const child = await runtime.issueDelegation({
    issuerId: router.id,
    subjectId: supplier.id,
    audience: supplier.id,
    scopes: ["catalog:read"],
    expiresInMs: 2 * 60 * 1000,
    parentChain: [root]
  });
  return { runtime, state, buyer, router, supplier, root, child, chain: [root, child] };
}

test("canonical JSON is key-order invariant and rejects unsafe values", () => {
  assert.equal(canonicalize({ z: 1, a: { y: true, x: "ok" } }), canonicalize({ a: { x: "ok", y: true }, z: 1 }));
  assert.throws(() => canonicalize({ n: Number.NaN }));
  assert.throws(() => canonicalize(JSON.parse('{"__proto__":{"polluted":true}}')));
});

test("creates non-exportable P-256 identities and verifies a valid delegated action", async () => {
  const world = await createWorld();
  const decision = await world.runtime.authorizeRequest(world.chain, {
    audience: world.supplier.id,
    scope: "catalog:read",
    action: "catalog:read"
  });
  assert.equal(decision.authorized, true);
  assert.equal(decision.subject, world.supplier.id);
  assert.equal(world.runtime.identities.get(world.buyer.id).privateKey.extractable, false);
});

test("rejects a tampered signed claim", async () => {
  const world = await createWorld();
  const tampered = {
    claims: { ...world.child.claims, scopes: ["catalog:read", "payment:approve"] },
    signature: world.child.signature
  };
  const decision = await world.runtime.verifyDelegationChain([world.root, tampered], {
    expectedAudience: world.supplier.id
  });
  assert.equal(decision.valid, false);
  assert.equal(decision.reason, "invalid_signature");
});

test("rejects an expired delegation chain", async () => {
  const world = await createWorld();
  world.state.now += 5 * 60 * 1000;
  const decision = await world.runtime.verifyDelegationChain(world.chain, {
    expectedAudience: world.supplier.id
  });
  assert.equal(decision.valid, false);
  assert.equal(decision.reason, "expired");
});

test("verification ignores caller-supplied time and uses the runtime clock", async () => {
  const world = await createWorld();
  world.state.now += 5 * 60 * 1000;
  const decision = await world.runtime.verifyDelegationChain(world.chain, {
    expectedAudience: world.supplier.id,
    now: world.state.now - 60 * 60 * 1000
  });
  assert.equal(decision.valid, false);
  assert.equal(decision.reason, "expired");
});

test("rejects an audience mismatch", async () => {
  const world = await createWorld();
  const decision = await world.runtime.verifyDelegationChain(world.chain, {
    expectedAudience: world.router.id
  });
  assert.equal(decision.valid, false);
  assert.equal(decision.reason, "audience_mismatch");
});

test("rejects scope escalation when a delegated agent tries to issue a child", async () => {
  const world = await createWorld();
  await assert.rejects(
    world.runtime.issueDelegation({
      issuerId: world.router.id,
      subjectId: world.supplier.id,
      audience: world.supplier.id,
      scopes: ["catalog:read", "payment:approve"],
      expiresInMs: 60 * 1000,
      parentChain: [world.root]
    }),
    /scope escalation/
  );
});

test("rejects a maliciously signed child that widens the parent's scope set", async () => {
  const world = await createWorld();
  const claims = { ...world.child.claims, scopes: ["catalog:read", "payment:approve"] };
  const signature = await signCanonical(
    world.runtime.identities.get(world.router.id).privateKey,
    claims,
    webcrypto
  );
  const forgedChild = { claims, signature };
  const decision = await world.runtime.verifyDelegationChain([world.root, forgedChild], {
    expectedAudience: world.supplier.id
  });
  assert.equal(decision.valid, false);
  assert.equal(decision.reason, "scope_escalation");
});

test("rejects child grants when the parent disallows sub-delegation", async () => {
  const world = await createWorld();
  const noSubdelegate = await world.runtime.issueDelegation({
    issuerId: world.buyer.id,
    subjectId: world.router.id,
    audience: world.supplier.id,
    scopes: ["catalog:read"],
    expiresInMs: 60 * 1000,
    allowDelegation: false
  });
  await assert.rejects(
    world.runtime.issueDelegation({
      issuerId: world.router.id,
      subjectId: world.supplier.id,
      audience: world.supplier.id,
      scopes: ["catalog:read"],
      expiresInMs: 30 * 1000,
      parentChain: [noSubdelegate]
    }),
    /sub-delegation/
  );
});

test("revoking a parent cascades to descendants and denies further use", async () => {
  const world = await createWorld();
  const affected = await world.runtime.revokeToken(world.root.claims.id, {
    actorId: world.buyer.id,
    reason: "test_revocation"
  });
  assert.ok(affected.includes(world.root.claims.id));
  assert.ok(affected.includes(world.child.claims.id));
  assert.equal(world.runtime.revocations.isRevoked(world.child.claims.id), true);
  const decision = await world.runtime.authorizeRequest(world.chain, {
    audience: world.supplier.id,
    scope: "catalog:read",
    action: "catalog:read"
  });
  assert.equal(decision.authorized, false);
  assert.equal(decision.reason, "revoked");
});

test("rejects action/scope confusion and wildcard scopes", async () => {
  const world = await createWorld();
  const decision = await world.runtime.authorizeRequest(world.chain, {
    audience: world.supplier.id,
    scope: "catalog:read",
    action: "payment:approve"
  });
  assert.equal(decision.authorized, false);
  assert.equal(decision.reason, "action_scope_mismatch");
  await assert.rejects(
    world.runtime.issueDelegation({
      issuerId: world.buyer.id,
      subjectId: world.router.id,
      audience: world.supplier.id,
      scopes: ["catalog:*"],
      expiresInMs: 60 * 1000
    }),
    /Scopes must be unique/
  );
});

test("audit chain detects event tampering", async () => {
  const world = await createWorld();
  const events = world.runtime.audit.getEvents();
  events[0].type = "identity.forged";
  const result = await world.runtime.audit.verify(events);
  assert.equal(result.valid, false);
  assert.equal(result.reason, "event_hash_mismatch");
});

test("rejects a child whose parent hash is invalid even with a valid child signature", async () => {
  const world = await createWorld();
  const claims = { ...world.child.claims, parentHash: "not-the-parent-hash" };
  const signature = await signCanonical(
    world.runtime.identities.get(world.router.id).privateKey,
    claims,
    webcrypto
  );
  const broken = { claims, signature };
  const decision = await world.runtime.verifyDelegationChain([world.root, broken], {
    expectedAudience: world.supplier.id
  });
  assert.equal(decision.valid, false);
  assert.equal(decision.reason, "parent_hash_mismatch");
});

test("rejects a reordered or disconnected delegation chain", async () => {
  const world = await createWorld();
  const decision = await world.runtime.verifyDelegationChain([world.child, world.root], {
    expectedAudience: world.supplier.id
  });
  assert.equal(decision.valid, false);
  assert.equal(decision.reason, "depth_discontinuity");
});
