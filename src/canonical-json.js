const FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);

export function canonicalize(value) {
  if (value === null) return "null";
  if (typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Canonical JSON rejects non-finite numbers.");
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (Array.isArray(value)) {
    const parts = [];
    for (let index = 0; index < value.length; index += 1) {
      if (!(index in value)) throw new TypeError("Canonical JSON rejects sparse arrays.");
      parts.push(canonicalize(value[index]));
    }
    return "[" + parts.join(",") + "]";
  }
  if (typeof value === "object") {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Canonical JSON accepts only plain objects.");
    }
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (FORBIDDEN_KEYS.has(key)) throw new TypeError("Unsafe object key: " + key);
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, "value")) {
        throw new TypeError("Canonical JSON rejects accessor properties.");
      }
      parts.push(JSON.stringify(key) + ":" + canonicalize(descriptor.value));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new TypeError("Unsupported canonical JSON value: " + typeof value);
}

export function canonicalBytes(value) {
  return new TextEncoder().encode(canonicalize(value));
}
