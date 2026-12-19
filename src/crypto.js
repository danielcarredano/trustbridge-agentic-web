import { canonicalBytes, canonicalize } from "./canonical-json.js";

function requireCrypto(cryptoApi) {
  if (!cryptoApi || !cryptoApi.subtle || typeof cryptoApi.getRandomValues !== "function") {
    throw new Error("Web Crypto is required. Use HTTPS or localhost in a supported browser.");
  }
  return cryptoApi;
}

export function base64UrlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  const encoded = globalThis.btoa(binary);
  return encoded.replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

export function base64UrlDecode(input) {
  if (typeof input !== "string" || !/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new TypeError("Invalid base64url value.");
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = globalThis.atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

export async function generateAgentKeyPair(cryptoApi = globalThis.crypto) {
  const crypto = requireCrypto(cryptoApi);
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"]
  );
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const fingerprintInput = canonicalBytes({
    crv: publicKeyJwk.crv,
    kty: publicKeyJwk.kty,
    x: publicKeyJwk.x,
    y: publicKeyJwk.y
  });
  const digest = await crypto.subtle.digest("SHA-256", fingerprintInput);
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyJwk,
    fingerprint: base64UrlEncode(new Uint8Array(digest))
  };
}

export async function signCanonical(privateKey, value, cryptoApi = globalThis.crypto) {
  const crypto = requireCrypto(cryptoApi);
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    canonicalBytes(value)
  );
  return base64UrlEncode(new Uint8Array(signature));
}

export async function verifyCanonical(publicKeyJwk, value, signature, cryptoApi = globalThis.crypto) {
  try {
    const crypto = requireCrypto(cryptoApi);
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      publicKeyJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"]
    );
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      base64UrlDecode(signature),
      canonicalBytes(value)
    );
  } catch {
    return false;
  }
}

export async function sha256Canonical(value, cryptoApi = globalThis.crypto) {
  const crypto = requireCrypto(cryptoApi);
  const digest = await crypto.subtle.digest("SHA-256", canonicalBytes(value));
  return base64UrlEncode(new Uint8Array(digest));
}

export function randomId(cryptoApi = globalThis.crypto, prefix = "tb") {
  const crypto = requireCrypto(cryptoApi);
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return prefix + "_" + base64UrlEncode(bytes);
}

export function publicIdentity(identity) {
  return {
    id: identity.id,
    name: identity.name,
    keyId: identity.keyId,
    algorithm: "ECDSA-P256-SHA256",
    fingerprint: identity.fingerprint,
    publicKeyJwk: identity.publicKeyJwk
  };
}

export function canonicalJsonText(value) {
  return canonicalize(value);
}
