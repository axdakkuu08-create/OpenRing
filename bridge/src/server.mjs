import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { mkdir, readFile, writeFile, chmod } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import selfsigned from 'selfsigned';
import { createBridgeServer } from './server-core.mjs';

const PORT = Number(process.env.OPENRING_BRIDGE_PORT ?? 8765);
if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535) throw new Error("Invalid OPENRING_BRIDGE_PORT");
const HOST = '127.0.0.1';
const stateDir = process.env.OPENRING_BRIDGE_HOME || join(homedir(), '.openring-buddy-bridge');

async function loadOrCreateIdentity() {
  await mkdir(stateDir, { recursive: true, mode: 0o700 });
  await chmod(stateDir, 0o700);
  const identityPath = join(stateDir, 'tls-identity.json');
  try {
    const stored = JSON.parse(await readFile(identityPath, 'utf8'));
    if (typeof stored.key !== 'string' || typeof stored.cert !== 'string') throw new Error('invalid TLS identity file');
    return { key: Buffer.from(stored.key, 'base64'), cert: Buffer.from(stored.cert, 'base64') };
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const now = new Date();
  const expiry = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);
  const generated = await selfsigned.generate([{ name: 'commonName', value: 'localhost' }], {
    keyType: 'ec', curve: 'P-256', algorithm: 'sha256',
    notBeforeDate: new Date(now.getTime() - 60_000), notAfterDate: expiry,
    extensions: [
      { name: 'basicConstraints', cA: false, critical: true },
      { name: 'keyUsage', digitalSignature: true, keyAgreement: true, critical: true },
      { name: 'extKeyUsage', serverAuth: true },
      { name: 'subjectAltName', altNames: [
        { type: 2, value: 'localhost' }, { type: 7, ip: '127.0.0.1' }, { type: 7, ip: '::1' },
      ] },
    ],
  });
  const key = Buffer.from(generated.private);
  const cert = Buffer.from(generated.cert);
  const record = JSON.stringify({ key: key.toString('base64'), cert: cert.toString('base64') });
  await writeFile(identityPath, record, { mode: 0o600, flag: 'wx' });
  await chmod(identityPath, 0o600);
  return { key, cert };
}

async function main() {
  if (!process.argv.includes('--pair')) {
    process.stderr.write('Pairing is disabled by default. Start deliberately with: node bridge/src/server.mjs --pair\n');
    process.exitCode = 2;
    return;
  }
  const { key, cert } = await loadOrCreateIdentity();
  const controllerTokenPath = join(stateDir, 'controller-token');
  let controllerToken;
  try {
    controllerToken = Buffer.from((await readFile(controllerTokenPath, 'utf8')).trim(), 'base64url');
    if (controllerToken.length !== 32) throw new Error('invalid controller token file');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    controllerToken = randomBytes(32);
    await writeFile(controllerTokenPath, controllerToken.toString('base64url'), { mode: 0o600, flag: 'wx' });
  }
  await chmod(controllerTokenPath, 0o600);
  const x509 = new X509Certificate(cert);
  const pin = createHash('sha256').update(x509.publicKey.export({ type: 'spki', format: 'der' })).digest('base64url');
  const pairingSecret = randomBytes(32);
  const bridge = createBridgeServer({ key, cert, pairingSecret, controllerToken });
  bridge.server.listen(PORT, HOST, () => {
    process.stdout.write('\nOpenRing Buddy bridge — LOCAL PAIRING WINDOW (3 minutes)\n');
    process.stdout.write(`Endpoint: https://${HOST}:${bridge.server.address().port}\n`);
    process.stdout.write(`Certificate SPKI pin (base64url): ${pin}\n`);
    process.stdout.write(`One-time pairing secret (base64url): ${pairingSecret.toString('base64url')}\n`);
    process.stdout.write('Enter both values in OpenRing → Settings → Buddy Bridge. Do not share them.\n');
    process.stdout.write('Buddy CLI command: node bridge/src/cli.mjs phone.status\n');
    process.stdout.write('Bound to loopback only; no LAN or internet listener. Press Ctrl+C to stop.\n\n');
    controllerToken.fill(0);
    pairingSecret.fill(0);
  });
  const stop = async () => { await bridge.close(); process.exit(0); };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
}

main().catch(error => {
  process.stderr.write(`Buddy bridge startup failed: ${error.message}\n`);
  process.exitCode = 1;
});
