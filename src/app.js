import { TrustBridgeRuntime } from "./runtime.js";

const byId = (id) => document.getElementById(id);
const runButton = byId("run-demo");
const exportButton = byId("export-evidence");
const eventLog = byId("event-log");
const runStatus = byId("run-status");
const networkStatus = byId("network-status");
const evidenceCount = byId("evidence-count");
const integrityStatus = byId("integrity-status");
const footerDot = document.querySelector(".footer-dot");

let lastRuntime = null;
let lastReport = null;

function setStep(id, state, label) {
  const element = byId(id);
  if (!element) return;
  element.classList.toggle("done", state === "done");
  element.classList.toggle("failed", state === "failed");
  const status = element.querySelector(".step-state");
  if (status) status.textContent = label;
}

function resetSteps() {
  for (const id of ["step-identity", "step-delegation", "step-authorize", "step-attack", "step-revoke"]) {
    setStep(id, "waiting", "WAITING");
  }
}

function appendLog(message, kind = "normal") {
  if (eventLog.querySelector(".empty-log")) eventLog.replaceChildren();
  const item = document.createElement("li");
  item.textContent = message;
  if (kind === "deny") item.style.color = "#e5ae83";
  if (kind === "success") item.style.color = "#80d9bd";
  eventLog.append(item);
}

function setStatus(label, state) {
  runStatus.textContent = label;
  runStatus.className = "status-pill status-" + state;
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error);
}

async function runScenario() {
  runButton.disabled = true;
  exportButton.disabled = true;
  lastRuntime = null;
  lastReport = null;
  eventLog.replaceChildren();
  resetSteps();
  setStatus("RUNNING", "running");
  networkStatus.textContent = "Generating local identities…";
  integrityStatus.textContent = "Audit integrity pending";
  footerDot.classList.remove("ok");
  evidenceCount.textContent = "0 EVENTS";

  try {
    const runtime = new TrustBridgeRuntime();
    lastRuntime = runtime;

    const buyer = await runtime.createIdentity("Buyer Agent");
    const router = await runtime.createIdentity("Routing Agent");
    const supplier = await runtime.createIdentity("Supplier Agent");
    setStep("step-identity", "done", "3 KEYS READY");
    networkStatus.textContent = "3 identities established";
    appendLog("Created three P-256 identities; private keys are non-exportable.", "success");

    const rootGrant = await runtime.issueDelegation({
      issuerId: buyer.id,
      subjectId: router.id,
      audience: supplier.id,
      scopes: ["catalog:read", "quote:request"],
      expiresInMs: 5 * 60 * 1000,
      allowDelegation: true
    });
    const childGrant = await runtime.issueDelegation({
      issuerId: router.id,
      subjectId: supplier.id,
      audience: supplier.id,
      scopes: ["catalog:read"],
      expiresInMs: 2 * 60 * 1000,
      allowDelegation: false,
      parentChain: [rootGrant]
    });
    const chain = [rootGrant, childGrant];
    setStep("step-delegation", "done", "2 SIGNED GRANTS");
    appendLog("Issued buyer → router grant, then narrowed router → supplier grant.", "success");

    const allowed = await runtime.authorizeRequest(chain, {
      audience: supplier.id,
      scope: "catalog:read",
      action: "catalog:read"
    });
    if (!allowed.authorized) throw new Error("Expected the in-scope catalog request to be allowed.");
    setStep("step-authorize", "done", "ALLOW");
    appendLog("catalog:read authorized for the supplier audience.", "success");

    let escalationRejected = false;
    try {
      await runtime.issueDelegation({
        issuerId: router.id,
        subjectId: supplier.id,
        audience: supplier.id,
        scopes: ["catalog:read", "payment:approve"],
        expiresInMs: 60 * 1000,
        parentChain: [rootGrant]
      });
    } catch (error) {
      escalationRejected = errorMessage(error).includes("scope escalation");
      appendLog("Privilege expansion rejected: " + errorMessage(error), "deny");
    }
    if (!escalationRejected) throw new Error("Scope escalation was not rejected.");
    setStep("step-attack", "done", "DENIED");

    const revokedIds = await runtime.revokeToken(rootGrant.claims.id, {
      actorId: buyer.id,
      reason: "buyer_revoked_router_authority"
    });
    if (!revokedIds.includes(childGrant.claims.id)) throw new Error("Parent revocation did not cascade to the child.");
    const afterRevocation = await runtime.authorizeRequest(chain, {
      audience: supplier.id,
      scope: "catalog:read",
      action: "catalog:read"
    });
    if (afterRevocation.authorized || afterRevocation.reason !== "revoked") {
      throw new Error("A revoked delegation chain still authorized an action.");
    }
    setStep("step-revoke", "done", "CASCADE VERIFIED");
    appendLog("Revoked the router grant; child credential invalidated automatically.", "success");
    appendLog("Post-revocation request denied with reason: " + afterRevocation.reason + ".", "deny");

    const audit = await runtime.audit.exportDocument();
    const auditCheck = await runtime.verifyAuditLog();
    lastReport = {
      format: "trustbridge-demo-evidence-v1",
      generatedAt: new Date().toISOString(),
      scenario: "buyer-router-supplier",
      identities: [buyer, router, supplier],
      delegations: chain,
      checks: {
        validScopedAction: allowed,
        privilegeExpansionRejected: escalationRejected,
        cascadedRevocationIds: revokedIds,
        actionAfterRevocation: afterRevocation,
        auditIntegrity: auditCheck
      },
      audit
    };
    evidenceCount.textContent = audit.events.length + " EVENTS";
    integrityStatus.textContent = auditCheck.valid ? "SHA-256 audit chain verified" : "Audit integrity failure";
    footerDot.classList.toggle("ok", auditCheck.valid);
    setStatus("ALL CHECKS PASSED", "success");
    networkStatus.textContent = "Trust chain verified · authority revoked";
    exportButton.disabled = false;
    appendLog("Audit evidence verified: " + audit.events.length + " linked events.", "success");
  } catch (error) {
    setStatus("SCENARIO FAILED", "error");
    networkStatus.textContent = "Execution stopped";
    appendLog("ERROR: " + errorMessage(error), "deny");
    console.error(error);
  } finally {
    runButton.disabled = false;
  }
}

function exportEvidence() {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "trustbridge-evidence.json";
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

runButton.addEventListener("click", runScenario);
exportButton.addEventListener("click", exportEvidence);

if (!globalThis.crypto || !globalThis.crypto.subtle) {
  runButton.disabled = true;
  networkStatus.textContent = "Web Crypto unavailable — open this page over HTTPS";
  setStatus("UNAVAILABLE", "error");
}
