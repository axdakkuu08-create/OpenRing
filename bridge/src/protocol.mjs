import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

export const PROTOCOL_VERSION = 1;
export const MAX_BODY_BYTES = 16 * 1024;
export const CLOCK_SKEW_MS = 30_000;
export const ALLOWED_READ_ONLY_COMMANDS = new Set([
  'phone.status',
]);

const b64u = (value) => Buffer.from(value).toString('base64url');
const fromB64u = (value) => Buffer.from(value, 'base64url');
const hmac = (key, value) => createHmac('sha256', key).update(value).digest();
const equal = (a, b) => a.length === b.length && timingSafeEqual(a, b);

export function deriveSessionKey(pairingSecret, clientNonce, serverNonce) {
  if (pairingSecret.length !== 32 || clientNonce.length !== 32 || serverNonce.length !== 32) {
    throw new Error('invalid pairing material');
  }
  return Buffer.from(hkdfSync('sha256', pairingSecret, Buffer.concat([clientNonce, serverNonce]), 'openring-buddy-bridge-v1', 32));
}

export function createPairProof(secret, clientId, clientNonce) {
  return b64u(hmac(secret, `pair-v1\n${clientId}\n${b64u(clientNonce)}`));
}

export function verifyPairProof(secret, clientId, clientNonce, proof) {
  let supplied;
  try { supplied = fromB64u(proof); } catch { return false; }
  return equal(hmac(secret, `pair-v1\n${clientId}\n${b64u(clientNonce)}`), supplied);
}

export function createServerProof(sessionKey, clientId, clientNonce, serverNonce) {
  return b64u(hmac(sessionKey, `server-v1\n${clientId}\n${b64u(clientNonce)}\n${b64u(serverNonce)}`));
}

export function verifyServerProof(sessionKey, clientId, clientNonce, serverNonce, proof) {
  let supplied;
  try { supplied = fromB64u(proof); } catch { return false; }
  return equal(hmac(sessionKey, `server-v1\n${clientId}\n${b64u(clientNonce)}\n${b64u(serverNonce)}`), supplied);
}

export function bodyDigest(body) {
  return createHash('sha256').update(body).digest('hex');
}

export function canonicalRequest({ method, path, timestamp, nonce, body }) {
  return `v1\n${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodyDigest(body)}`;
}

export function signRequest(sessionKey, request) {
  return b64u(hmac(sessionKey, canonicalRequest(request)));
}

export function verifyRequest(sessionKey, request, signature) {
  let supplied;
  try { supplied = fromB64u(signature); } catch { return false; }
  return equal(hmac(sessionKey, canonicalRequest(request)), supplied);
}

export function newNonce() { return b64u(randomBytes(24)); }


/** Verify request MAC, clock window and per-session nonce uniqueness. */
export function verifyAuthenticatedRequest(sessionKey, request, signature, replayCache, now = Date.now()) {
  const timestamp = Number(request.timestamp);
  if (!Number.isSafeInteger(timestamp) || Math.abs(now - timestamp) > CLOCK_SKEW_MS) return false;
  if (typeof request.nonce !== 'string' || request.nonce.length < 20 || request.nonce.length > 80) return false;
  if (!verifyRequest(sessionKey, request, signature)) return false;
  const cutoff = now - CLOCK_SKEW_MS;
  for (const [nonce, seenAt] of replayCache) if (seenAt < cutoff) replayCache.delete(nonce);
  if (replayCache.has(request.nonce) || replayCache.size >= 4096) return false;
  replayCache.set(request.nonce, now);
  return true;
}
