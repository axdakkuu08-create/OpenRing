import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import https from 'node:https';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, X509Certificate, randomBytes } from 'node:crypto';
import { createPairProof, deriveSessionKey, verifyServerProof, signRequest } from '../src/protocol.mjs';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));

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
  return { 'x-openring-client': clientId, 'x-openring-timestamp': timestamp, 'x-openring-nonce': nonce,
    'x-openring-signature': signRequest(key, { method: 'POST', path, timestamp, nonce, body: Buffer.from(body) }) };
}

async function waitFor(predicate, child, getError) {
  const deadline = Date.now() + 10_000;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`timeout: ${getError()}`);
    if (child.exitCode !== null) throw new Error(`process exited ${child.exitCode}: ${getError()}`);
    await new Promise(resolve => setTimeout(resolve, 25));
  }
}

test('real Buddy server CLI and Buddy command CLI complete a phone.status round-trip', async () => {
  const home = await mkdtemp(join(tmpdir(), 'openring-buddy-cli-'));
  const server = spawn(process.execPath, ['bridge/src/server.mjs', '--pair'], {
    cwd: repoRoot, env: { ...process.env, OPENRING_BRIDGE_HOME: home, OPENRING_BRIDGE_PORT: '0' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '', stderr = '';
  server.stdout.setEncoding('utf8'); server.stderr.setEncoding('utf8');
  server.stdout.on('data', chunk => { output += chunk; });
  server.stderr.on('data', chunk => { stderr += chunk; });
  let commandCli;
  try {
    await waitFor(() => output.includes('One-time pairing secret'), server, () => stderr);
    const endpoint = output.match(/Endpoint: https:\/\/127\.0\.0\.1:(\d+)/);
    const pinMatch = output.match(/Certificate SPKI pin \(base64url\): ([A-Za-z0-9_-]+)/);
    const secretMatch = output.match(/One-time pairing secret \(base64url\): ([A-Za-z0-9_-]+)/);
    assert.ok(endpoint && pinMatch && secretMatch);
    const port = Number(endpoint[1]);
    const identity = JSON.parse(await readFile(join(home, 'tls-identity.json'), 'utf8'));
    const cert = Buffer.from(identity.cert, 'base64');
    const x509 = new X509Certificate(cert);
    const pin = createHash('sha256').update(x509.publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
    assert.equal(pin, pinMatch[1]);
    assert.equal((await stat(join(home, 'tls-identity.json'))).mode & 0o777, 0o600);
    assert.equal((await stat(join(home, 'controller-token'))).mode & 0o777, 0o600);

    const secret = Buffer.from(secretMatch[1], 'base64url');
    assert.equal(secret.length, 32);
    const clientId = 'cli-phone-client';
    const clientNonce = randomBytes(32);
    const paired = await request(port, cert, '/v1/pair', JSON.stringify({
      clientId, clientNonce: clientNonce.toString('base64url'), proof: createPairProof(secret, clientId, clientNonce),
    }));
    assert.equal(paired.status, 200);
    const serverNonce = Buffer.from(paired.json.serverNonce, 'base64url');
    const sessionKey = deriveSessionKey(secret, clientNonce, serverNonce);
    assert.equal(verifyServerProof(sessionKey, clientId, clientNonce, serverNonce, paired.json.serverProof), true);

    commandCli = spawn(process.execPath, ['bridge/src/cli.mjs', 'phone.status'], {
      cwd: repoRoot, env: { ...process.env, OPENRING_BRIDGE_HOME: home, OPENRING_BRIDGE_PORT: String(port) },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let cliOut = '', cliErr = '';
    commandCli.stdout.setEncoding('utf8'); commandCli.stderr.setEncoding('utf8');
    commandCli.stdout.on('data', chunk => { cliOut += chunk; });
    commandCli.stderr.on('data', chunk => { cliErr += chunk; });
    await waitFor(() => cliOut.includes('Queued phone.status'), commandCli, () => cliErr);
    const pollBody = '{}';
    const poll = await request(port, cert, '/v1/poll', pollBody, phoneHeaders(sessionKey, clientId, '/v1/poll', pollBody));
    assert.equal(poll.status, 200);
    assert.equal(poll.json.command, 'phone.status');
    const resultBody = JSON.stringify({ commandId: poll.json.commandId, result: {
      manufacturer: 'TestVendor', model: 'TestPhone', androidApi: 36, openRingVersion: '0.1.2', accessibilityConnected: false,
    } });
    const posted = await request(port, cert, '/v1/result', resultBody, phoneHeaders(sessionKey, clientId, '/v1/result', resultBody));
    assert.equal(posted.status, 200);
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error(`CLI did not finish: ${cliErr}`)), 5000);
      commandCli.once('exit', code => { clearTimeout(timeout); code === 0 ? resolve() : reject(new Error(`CLI exit ${code}: ${cliErr}`)); });
    });
    assert.match(cliOut, /TestPhone/);
    assert.match(output, /Bound to loopback only/);
  } finally {
    commandCli?.kill('SIGTERM');
    server.kill('SIGTERM');
    if (server.exitCode === null) await new Promise(resolve => server.once('exit', resolve));
    await rm(home, { recursive: true, force: true });
  }
});
