import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const readJson = async (path) => JSON.parse(await readFile(new URL("../" + path, import.meta.url), "utf8"));
const manifest = await readJson("agent-manifest.json");
const network = await readJson("agent-network.json");
const delegationSchema = await readJson("schemas/delegation.schema.json");
const manifestSchema = await readJson("schemas/agent-manifest.schema.json");
const networkSchema = await readJson("schemas/agent-network.schema.json");

assert.equal(manifest.manifestVersion, "trustbridge/0.1");
assert.equal(network.networkVersion, "trustbridge/0.1");
assert.equal(manifest.agentNetwork, "./agent-network.json");
assert.equal(network.manifest, "./agent-manifest.json");
assert.equal(manifest.identity.algorithm, "ECDSA-P256-SHA256");
assert.equal(manifest.delegation.wildcardScopes, false);
assert.equal(manifest.securityProfile.childScopesMustBeSubset, true);
assert.equal(manifest.securityProfile.revokingParentInvalidatesDescendants, true);
assert.equal(delegationSchema.title, "TrustBridge Signed Delegation Envelope");
assert.equal(manifestSchema.title, "TrustBridge Agent Manifest");
assert.equal(networkSchema.title, "TrustBridge Agent Network");

const agentIds = new Set(network.agents.map((agent) => agent.id));
assert.equal(agentIds.size, network.agents.length, "Agent IDs must be unique.");
for (const edge of network.delegationEdges) {
  assert.ok(agentIds.has(edge.from), "Unknown delegation issuer: " + edge.from);
  assert.ok(agentIds.has(edge.to), "Unknown delegation subject: " + edge.to);
  assert.ok(agentIds.has(edge.audience), "Unknown delegation audience: " + edge.audience);
}
for (const action of network.actions) {
  assert.match(action.scope, /^[a-z][a-z0-9_-]{1,31}:[a-z][a-z0-9:_-]{0,47}$/);
}

const graph = new Map([...agentIds].map((id) => [id, []]));
for (const edge of network.delegationEdges) graph.get(edge.from).push(edge.to);
const visiting = new Set();
const visited = new Set();
function visit(node) {
  if (visiting.has(node)) throw new Error("Delegation network contains a cycle at " + node);
  if (visited.has(node)) return;
  visiting.add(node);
  for (const child of graph.get(node) ?? []) visit(child);
  visiting.delete(node);
  visited.add(node);
}
for (const id of agentIds) visit(id);

console.log("Manifest, network, schemas, references, and delegation graph validated.");
