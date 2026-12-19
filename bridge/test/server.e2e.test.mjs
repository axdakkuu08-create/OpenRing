import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { randomBytes } from 'node:crypto';
import selfsigned from 'selfsigned';
import { createBridgeServer } from '../src/server-core.mjs';
import { deriveSessionKey, createPairProof, verifyServerProof, signRequest } from '../src/protocol.mjs';

function request(port, cert, path, body, headers = {}, method = 'POST') {
  return new Promise((resolve, reject) => {
    const bytes = Buffer.from(body);
    const req = https.request({ hostname: '127.0.0.1', port, path, method, ca: cert,
      headers: { 'content-type': 'application/json', ...(method === 'POST' ? { 'content-length': bytes.length } : {}), ...headers } }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(chunks).toString()) }));
    });
    req.on('error', reject);
    req.end(bytes);
  });
}

function phoneHeaders(key, clientId, path, body) {
  const timestamp = String(Date.now());
  const nonce = randomBytes(24).toString('base64url');
  return {
    'x-openring-client': clientId,
    'x-openring-timestamp': timestamp,
    'x-openring-nonce': nonce,
    'x-openring-signature': signRequest(key, { method: 'POST', path, timestamp, nonce, body: Buffer.from(body) }),
  };
}

test('TLS pair → Buddy submits command → Android client polls and returns result', async () => {
  const generated = await selfsigned.generate([{ name: 'commonName', value: 'localhost' }], {
    keyType: 'ec', curve: 'P-256', algorithm: 'sha256',
    notBeforeDate: new Date(Date.now() - 60_000), notAfterDate: new Date(Date.now() + 86_400_000),
    extensions: [
      { name: 'basicConstraints', cA: false, critical: true },
      { name: 'keyUsage', digitalSignature: true, keyAgreement: true, critical: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectAltName', altNames: [{ type: 7, ip: '127.0.0.1' }] },
    ],
  });
  const cert = Buffer.from(generated.cert);
  const pairingSecret = randomBytes(32);
  const controllerToken = randomBytes(32);
  const bridge = createBridgeServer({ key: Buffer.from(generated.private), cert, pairingSecret, controllerToken });
  await new Promise(resolve => bridge.server.listen(0, '127.0.0.1', resolve));
  const port = bridge.server.address().port;
  try {
    const clientId = 'phone-e2e-001';
    const clientNonce = randomBytes(32);
    const pairBody = JSON.stringify({ clientId, clientNonce: clientNonce.toString('base64url'), proof: createPairProof(pairingSecret, clientId, clientNonce) });
    const pair = await request(port, cert, '/v1/pair', pairBody);
    assert.equal(pair.status, 200);
    const serverNonce = Buffer.from(pair.json.serverNonce, 'base64url');
    const sessionKey = deriveSessionKey(pairingSecret, clientNonce, serverNonce);
    assert.equal(verifyServerProof(sessionKey, clientId, clientNonce, serverNonce, pair.json.serverProof), true);
    const secondPair = await request(port, cert, '/v1/pair', pairBody);
    assert.equal(secondPair.status, 410, 'pairing secret is single-use');

    const unauthenticatedSubmit = await request(port, cert, '/v1/submit', JSON.stringify({ command: 'phone.status' }));
    assert.equal(unauthenticatedSubmit.status, 401);

    const submitBody = JSON.stringify({ command: 'phone.status' });
    const submitted = await request(port, cert, '/v1/submit', submitBody, { authorization: `Bearer ${controllerToken.toString('base64url')}` });
    assert.equal(submitted.status, 202);
    const commandId = submitted.json.commandId;

    const pollBody = '{}';
    const poll = await request(port, cert, '/v1/poll', pollBody, phoneHeaders(sessionKey, clientId, '/v1/poll', pollBody));
    assert.equal(poll.status, 200);
    assert.equal(poll.json.command, 'phone.status');
    assert.equal(poll.json.commandId, commandId);
    const replayedPoll = await request(port, cert, '/v1/poll', pollBody, phoneHeaders(sessionKey, clientId, '/v1/poll', pollBody));
    assert.equal(replayedPoll.status, 200, 'a fresh nonce permits the next empty poll');
    assert.equal(replayedPoll.json.command, null);

    const resultBody = JSON.stringify({ commandId, result: { manufacturer: 'TestVendor', model: 'TestPhone', androidApi: 36, openRingVersion: '0.1.2', accessibilityConnected: false } });
    const resultPost = await request(port, cert, '/v1/result', resultBody, phoneHeaders(sessionKey, clientId, '/v1/result', resultBody));
    assert.equal(resultPost.status, 200);
    const result = await request(port, cert, `/v1/result/${commandId}`, '', { authorization: `Bearer ${controllerToken.toString('base64url')}` }, 'GET');
    assert.equal(result.status, 200);
    assert.equal(result.json.complete, true);
    assert.equal(result.json.result.model, 'TestPhone');

    const forbiddenBody = JSON.stringify({ command: 'shell.exec' });
    const forbidden = await request(port, cert, '/v1/submit', forbiddenBody, { authorization: `Bearer ${controllerToken.toString('base64url')}` });
    assert.equal(forbidden.status, 403);

    const revokeBody = '{}';
    const revoked = await request(port, cert, '/v1/revoke', revokeBody, phoneHeaders(sessionKey, clientId, '/v1/revoke', revokeBody));
    assert.equal(revoked.status, 200);
    const afterRevoke = await request(port, cert, '/v1/poll', '{}', phoneHeaders(sessionKey, clientId, '/v1/poll', '{}'));
    assert.equal(afterRevoke.status, 401);
  } finally {
    await bridge.close();
  }
});
