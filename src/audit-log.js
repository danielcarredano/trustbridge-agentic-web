import { sha256Canonical } from "./crypto.js";

export class AuditLog {
  #events = [];

  constructor({ cryptoApi = globalThis.crypto, clock = () => Date.now() } = {}) {
    this.cryptoApi = cryptoApi;
    this.clock = clock;
  }

  async append(entry) {
    if (!entry || typeof entry.type !== "string" || typeof entry.actor !== "string") {
      throw new TypeError("Audit entries require string type and actor fields.");
    }
    const previousHash = this.#events.length ? this.#events[this.#events.length - 1].hash : null;
    const payload = {
      sequence: this.#events.length + 1,
      timestamp: this.clock(),
      type: entry.type,
      actor: entry.actor,
      subject: entry.subject ?? null,
      objectHash: entry.objectHash ?? null,
      details: entry.details ?? {},
      previousHash
    };
    const hash = await sha256Canonical(payload, this.cryptoApi);
    const event = Object.freeze({ ...payload, hash });
    this.#events.push(event);
    return { ...event };
  }

  getEvents() {
    return this.#events.map((event) => ({
      ...event,
      details: structuredClone(event.details)
    }));
  }

  async verify(events = this.#events) {
    let previousHash = null;
    for (let index = 0; index < events.length; index += 1) {
      const event = events[index];
      if (event.sequence !== index + 1 || event.previousHash !== previousHash) {
        return { valid: false, failedAt: index + 1, reason: "sequence_or_link_mismatch" };
      }
      const { hash, ...payload } = event;
      const expected = await sha256Canonical(payload, this.cryptoApi);
      if (expected !== hash) {
        return { valid: false, failedAt: index + 1, reason: "event_hash_mismatch" };
      }
      previousHash = hash;
    }
    return { valid: true, count: events.length, headHash: previousHash };
  }

  async exportDocument() {
    const events = this.getEvents();
    return {
      format: "trustbridge-audit-v1",
      generatedAt: this.clock(),
      integrity: await this.verify(events),
      events
    };
  }
}
