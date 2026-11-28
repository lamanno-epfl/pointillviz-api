// Signed, stateless tokens and the hashes built from the Worker's secrets.
//
// A token is "v1.<payload>.<signature>", both parts base64url. The payload is JSON
// with the token's type ("typ") and its expiry in seconds ("exp"); the signature is
// HMAC-SHA256 over "v1.<payload>". Nothing about a token is stored anywhere: it is
// valid while its signature checks out, its type is the one asked for and it has
// not expired.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The bytes of a base64url string, or null when it is not one. */
export function fromBase64Url(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) return null;
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}

const importedKeys = new Map();

function hmacKey(secret) {
  let key = importedKeys.get(secret);
  if (!key) {
    key = crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
    importedKeys.set(secret, key);
  }
  return key;
}

/** A token of the given type that carries `data` and expires after `ttlSeconds`. */
export async function signToken(secret, type, data, ttlSeconds, now = Date.now()) {
  const payload = { ...data, typ: type, exp: Math.floor(now / 1000) + ttlSeconds };
  const body = toBase64Url(encoder.encode(JSON.stringify(payload)));
  const signature = await crypto.subtle.sign("HMAC", await hmacKey(secret), encoder.encode(`v1.${body}`));
  return `v1.${body}.${toBase64Url(new Uint8Array(signature))}`;
}

/** The payload of a valid, unexpired token of the given type, or null. */
export async function verifyToken(secret, type, token, now = Date.now()) {
  if (typeof token !== "string" || token.length > 4096) return null;
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return null;
  const signature = fromBase64Url(parts[2]);
  const body = fromBase64Url(parts[1]);
  if (!signature || !body || signature.length !== 32) return null;
  const valid = await crypto.subtle.verify("HMAC", await hmacKey(secret), signature, encoder.encode(`v1.${parts[1]}`));
  if (!valid) return null;
  let payload;
  try {
    payload = JSON.parse(decoder.decode(body));
  } catch {
    return null;
  }
  if (!payload || typeof payload !== "object" || payload.typ !== type) return null;
  if (typeof payload.exp !== "number" || payload.exp * 1000 <= now) return null;
  return payload;
}

/** HMAC-SHA256 of `text` under `secret`, as 64 hex characters. */
export async function hmacHex(secret, text) {
  const mac = await crypto.subtle.sign("HMAC", await hmacKey(secret), encoder.encode(text));
  return [...new Uint8Array(mac)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** SHA-256 of `text`, base64url: the challenge that belongs to a verifier. */
export async function sha256Base64Url(text) {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text))));
}
