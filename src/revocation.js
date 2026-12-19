export class RevocationRegistry {
  #children = new Map();
  #revoked = new Map();
  #known = new Set();

  register(tokenId, parentId = null) {
    if (typeof tokenId !== "string" || !tokenId) throw new TypeError("A token ID is required.");
    if (this.#known.has(tokenId)) throw new Error("Duplicate delegation ID.");
    this.#known.add(tokenId);
    if (parentId) {
      if (!this.#known.has(parentId)) throw new Error("Parent delegation must be registered first.");
      const children = this.#children.get(parentId) ?? new Set();
      children.add(tokenId);
      this.#children.set(parentId, children);
      const inheritedRevocation = this.#revoked.get(parentId);
      if (inheritedRevocation) {
        this.#revoked.set(tokenId, {
          ...inheritedRevocation,
          tokenId,
          inherited: true
        });
      }
    }
  }

  revokeCascade(tokenId, { actor, reason, timestamp = Date.now() } = {}) {
    if (!this.#known.has(tokenId)) throw new Error("Unknown delegation ID.");
    if (typeof actor !== "string" || !actor) throw new TypeError("A revocation actor is required.");
    const pending = [tokenId];
    const visited = new Set();
    const revokedIds = [];
    while (pending.length) {
      const current = pending.pop();
      if (visited.has(current)) continue;
      visited.add(current);
      const prior = this.#revoked.get(current);
      if (!prior) {
        this.#revoked.set(current, {
          tokenId: current,
          actor,
          reason: String(reason ?? "unspecified"),
          timestamp,
          cascadeRoot: tokenId,
          inherited: current !== tokenId
        });
        revokedIds.push(current);
      }
      for (const child of this.#children.get(current) ?? []) pending.push(child);
    }
    return revokedIds;
  }

  isRevoked(tokenId) {
    return this.#revoked.has(tokenId);
  }

  getRecord(tokenId) {
    const record = this.#revoked.get(tokenId);
    return record ? { ...record } : null;
  }

  listRevoked() {
    return [...this.#revoked.values()].map((record) => ({ ...record }));
  }
}
