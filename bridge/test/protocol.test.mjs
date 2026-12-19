import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  deriveSessionKey, createPairProof, verifyPairProof, createServerProof,
  verifyServerProof, signRequest, verifyRequest, verifyAuthenticatedRequest, ALLOWED_READ_ONLY_COMMANDS,
} from '../src/protocol.mjs';

test('HKDF matches the documented Android cross-language test vector', () => {
  const bytes = (start) => Buffer.from(Array.from({ length: 32 }, (_, i) => (start + i) & 255));
  const key = deriveSessionKey(bytes(0), bytes(32), bytes(64));
  assert.equal(key.toString('hex'), '49824f37dd7874c96afbfac48c2aac784d2f615ba4297d62f775f053bb3d57af');
});

test('pairing proof verifies and rejects modified proof', () => {
  const secret = randomBytes(32), nonce = randomBytes(32), proof = createPairProof(secret, 'test-client', nonce);
  assert.equal(verifyPairProof(secret, 'test-client', nonce, proof), true);
  assert.equal(verifyPairProof(secret, 'other-client', nonce, proof), false);
});

test('server proof binds both nonces and client identity', () => {
  const secret = randomBytes(32), client = randomBytes(32), server = randomBytes(32);
  const key = deriveSessionKey(secret, client, server);
  const proof = createServerProof(key, 'client-a', client, server);
  assert.equal(verifyServerProof(key, 'client-a', client, server, proof), true);
  assert.equal(verifyServerProof(key, 'client-b', client, server, proof), false);
});

test('request MAC binds method, path, timestamp, nonce and body', () => {
  const key = randomBytes(32), body = Buffer.from('{"command":"phone.status"}');
  const request = { method: 'POST', path: '/v1/command', timestamp: '1700000000000', nonce: 'n-1', body };
  const mac = signRequest(key, request);
  assert.equal(verifyRequest(key, request, mac), true);
  assert.equal(verifyRequest(key, { ...request, path: '/v1/other' }, mac), false);
  assert.equal(verifyRequest(key, { ...request, body: Buffer.from('{}') }, mac), false);
});

test('command allowlist is read-only and does not include arbitrary execution', () => {
  assert.equal(ALLOWED_READ_ONLY_COMMANDS.has('phone.status'), true);
  assert.equal(ALLOWED_READ_ONLY_COMMANDS.has('shell.exec'), false);
  assert.equal(ALLOWED_READ_ONLY_COMMANDS.has('phone.tap'), false);
});


test('authenticated requests reject stale timestamps and replayed nonces', () => {
  const key = randomBytes(32), now = 1_800_000_000_000;
  const request = { method: 'POST', path: '/v1/command', timestamp: String(now), nonce: 'nonce-value-1234567890', body: Buffer.from('{}') };
  const mac = signRequest(key, request);
  const replay = new Map();
  assert.equal(verifyAuthenticatedRequest(key, request, mac, replay, now), true);
  assert.equal(verifyAuthenticatedRequest(key, request, mac, replay, now), false);
  const stale = { ...request, timestamp: String(now - 60_000), nonce: 'another-nonce-value-123456' };
  assert.equal(verifyAuthenticatedRequest(key, stale, signRequest(key, stale), replay, now), false);
});


test('cross-language values match the Android Kotlin test vectors', () => {
  const bytes = start => Buffer.from(Array.from({ length: 32 }, (_, i) => (start + i) & 255));
  const secret = bytes(0), client = bytes(32), server = bytes(64), clientId = 'test-client-01';
  const key = deriveSessionKey(secret, client, server);
  assert.equal(createPairProof(secret, clientId, client), 'W5UYdbwKuDiPdQFHbKrAhRwAI6vKHsesE-hHPUtcSmU');
  assert.equal(createServerProof(key, clientId, client, server), '4_hHQNnvrKQu1oQGMU04NoDaM6EmupIxifXRmAoJzVg');
  assert.equal(signRequest(key, {
    method: 'POST', path: '/v1/command', timestamp: '1700000000000', nonce: 'nonce-value-1234567890',
    body: Buffer.from('{"command":"phone.status"}'),
  }), 'vU1UuFQOVYS2fKlNNlGukh-mWB4TYDIopPUldIrLPnE');
});
