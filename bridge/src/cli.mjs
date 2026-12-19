import https from 'node:https';
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';

const stateDir = process.env.OPENRING_BRIDGE_HOME || join(homedir(), '.openring-buddy-bridge');
const PORT = Number(process.env.OPENRING_BRIDGE_PORT ?? 8765);
const HOST = '127.0.0.1';

function request(cert, token, path, method, body = '') {
  return new Promise((resolve, reject) => {
    const bytes = Buffer.from(body);
    const req = https.request({
      hostname: HOST, port: PORT, path, method, ca: cert,
      headers: {
        authorization: `Bearer ${token}`,
        ...(method === 'POST' ? { 'content-type': 'application/json', 'content-length': bytes.length } : {}),
      },
    }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        let value = {};
        try { value = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { }
        if ((res.statusCode ?? 500) >= 400) return reject(new Error(value.error || `HTTP ${res.statusCode}`));
        resolve({ status: res.statusCode, value });
      });
    });
    req.on('error', reject);
    req.end(bytes);
  });
}

async function main() {
  const command = process.argv[2];
  if (command !== 'phone.status' || process.argv.length !== 3) {
    process.stderr.write('Allowed command: node bridge/src/cli.mjs phone.status\n');
    process.exitCode = 2;
    return;
  }
  const [cert, token] = await Promise.all([
    readFile(join(stateDir, 'tls-identity.json')).then(raw => Buffer.from(JSON.parse(raw.toString()).cert, 'base64')),
    readFile(join(stateDir, 'controller-token'), 'utf8').then(value => value.trim()),
  ]);
  const deadline = Date.now() + 20_000;
  const queued = await request(cert, token, '/v1/submit', 'POST', JSON.stringify({ command }));
  const commandId = queued.value.commandId;
  process.stdout.write(`Queued ${command} (${commandId}). Waiting for OpenRing…\n`);
  while (Date.now() < deadline) {
    const result = await request(cert, token, `/v1/result/${commandId}`, 'GET');
    if (result.value.complete) {
      process.stdout.write(`${JSON.stringify(result.value.result, null, 2)}\n`);
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 300));
  }
  process.stderr.write('Timed out waiting for OpenRing. Keep the Buddy Bridge listener active and retry.\n');
  process.exitCode = 1;
}

main().catch(error => {
  process.stderr.write(`Buddy bridge command failed: ${error.message}\n`);
  process.exitCode = 1;
});
