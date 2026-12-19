import { createServer } from 'node:https';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  PROTOCOL_VERSION, MAX_BODY_BYTES, ALLOWED_READ_ONLY_COMMANDS,
  deriveSessionKey, verifyPairProof, createServerProof,
  verifyAuthenticatedRequest,
} from './protocol.mjs';

const json = (res, status, value) => {
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'connection': 'close',
  });
  res.end(body);
};

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).sort().join(',') === [...keys].sort().join(',');
}

function bearerMatches(header, token) {
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return false;
  let supplied;
  try { supplied = Buffer.from(header.slice(7), 'base64url'); } catch { return false; }
  return supplied.length === token.length && timingSafeEqual(supplied, token);
}

export function createBridgeServer({ key, cert, pairingSecret, controllerToken, pairingExpiresAt = Date.now() + 180_000, now = () => Date.now() }) {
  if (!key || !cert || !Buffer.isBuffer(pairingSecret) || pairingSecret.length !== 32 ||
      !Buffer.isBuffer(controllerToken) || controllerToken.length !== 32) {
    throw new Error('TLS identity, pairing secret, and controller token are required');
  }
  let activePairingSecret = Buffer.from(pairingSecret);
  const adminToken = Buffer.from(controllerToken);
  let expiresAt = pairingExpiresAt;
  let failedPairAttempts = 0;
  const sessions = new Map();
  const commandQueue = [];
  const pendingCommands = new Map();
  const completedResults = new Map();
  const pruneExpiredCommands = () => {
    const cutoff = now() - 15_000;
    for (const [id, command] of pendingCommands) {
      if (command.createdAt < cutoff) pendingCommands.delete(id);
    }
    for (let index = commandQueue.length - 1; index >= 0; index--) {
      if (!pendingCommands.has(commandQueue[index].commandId)) commandQueue.splice(index, 1);
    }
  };
  const expiryTimer = setTimeout(() => {
    activePairingSecret?.fill(0);
    activePairingSecret = null;
  }, Math.max(0, pairingExpiresAt - now()));
  expiryTimer.unref?.();

  const server = createServer({ key, cert, minVersion: 'TLSv1.2' }, async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'https://127.0.0.1');
      if (url.search) return json(res, 400, { error: 'query_not_allowed' });
      if (req.method === 'GET' && url.pathname === '/v1/health') {
        return json(res, 200, { ok: true, protocol: PROTOCOL_VERSION });
      }
      if (req.method === 'GET' && url.pathname.startsWith('/v1/result/')) {
        pruneExpiredCommands();
        if (!bearerMatches(req.headers.authorization, adminToken)) return json(res, 401, { error: 'controller_authentication_failed' });
        const commandId = url.pathname.slice('/v1/result/'.length);
        if (!/^[0-9a-f-]{36}$/i.test(commandId)) return json(res, 400, { error: 'invalid_command_id' });
        if (completedResults.has(commandId)) {
          const result = completedResults.get(commandId);
          completedResults.delete(commandId);
          return json(res, 200, { complete: true, result });
        }
        const pending = pendingCommands.get(commandId);
        if (pending && now() - pending.createdAt > 15_000) {
          pendingCommands.delete(commandId);
          return json(res, 410, { error: 'command_expired' });
        }
        if (pending) return json(res, 202, { complete: false });
        return json(res, 404, { error: 'unknown_command' });
      }
      if (req.method !== 'POST' || !['/v1/pair', '/v1/poll', '/v1/result', '/v1/revoke', '/v1/submit'].includes(url.pathname)) {
        return json(res, 404, { error: 'not_found' });
      }
      if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
        return json(res, 415, { error: 'json_required' });
      }
      const body = await readBody(req);
      let payload;
      try { payload = JSON.parse(body.toString('utf8')); }
      catch { return json(res, 400, { error: 'invalid_json' }); }

      if (url.pathname === '/v1/pair') {
        if (!exactKeys(payload, ['clientId', 'clientNonce', 'proof'])) return json(res, 400, { error: 'invalid_schema' });
        if (!activePairingSecret || now() > expiresAt || failedPairAttempts >= 5) return json(res, 410, { error: 'pairing_window_closed' });
        if (typeof payload.clientId !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(payload.clientId)) return json(res, 400, { error: 'invalid_client_id' });
        let clientNonce;
        try { clientNonce = Buffer.from(payload.clientNonce, 'base64url'); } catch { return json(res, 400, { error: 'invalid_nonce' }); }
        if (clientNonce.length !== 32 || typeof payload.proof !== 'string') return json(res, 400, { error: 'invalid_pair_proof' });
        if (!verifyPairProof(activePairingSecret, payload.clientId, clientNonce, payload.proof)) {
          failedPairAttempts += 1;
          return json(res, 401, { error: 'pairing_rejected' });
        }
        const serverNonce = randomBytes(32);
        const sessionKey = deriveSessionKey(activePairingSecret, clientNonce, serverNonce);
        const serverProof = createServerProof(sessionKey, payload.clientId, clientNonce, serverNonce);
        for (const session of sessions.values()) session.key.fill(0);
        sessions.clear();
        sessions.set(payload.clientId, { key: sessionKey, replay: new Map() });
        activePairingSecret.fill(0);
        activePairingSecret = null;
        clearTimeout(expiryTimer);
        return json(res, 200, { protocol: PROTOCOL_VERSION, serverNonce: serverNonce.toString('base64url'), serverProof });
      }

      if (url.pathname === '/v1/submit') {
        pruneExpiredCommands();
        if (!bearerMatches(req.headers.authorization, adminToken)) return json(res, 401, { error: 'controller_authentication_failed' });
        if (!exactKeys(payload, ['command']) || typeof payload.command !== 'string') return json(res, 400, { error: 'invalid_schema' });
        if (!ALLOWED_READ_ONLY_COMMANDS.has(payload.command)) return json(res, 403, { error: 'command_not_allowed' });
        if (sessions.size === 0) return json(res, 503, { error: 'phone_not_paired' });
        if (commandQueue.length >= 32 || pendingCommands.size >= 32 || completedResults.size >= 32) return json(res, 429, { error: 'command_queue_full' });
        const commandId = randomUUID();
        const command = { commandId, command: payload.command, createdAt: now() };
        commandQueue.push(command);
        pendingCommands.set(commandId, command);
        return json(res, 202, { commandId, queued: true });
      }

      const clientId = req.headers['x-openring-client'];
      const timestamp = req.headers['x-openring-timestamp'];
      const nonce = req.headers['x-openring-nonce'];
      const signature = req.headers['x-openring-signature'];
      if (typeof clientId !== 'string' || typeof timestamp !== 'string' || typeof nonce !== 'string' || typeof signature !== 'string') {
        return json(res, 401, { error: 'authentication_required' });
      }
      const session = sessions.get(clientId);
      if (!session) return json(res, 401, { error: 'unknown_session' });
      const request = { method: req.method, path: url.pathname, timestamp, nonce, body };
      if (!verifyAuthenticatedRequest(session.key, request, signature, session.replay, now())) {
        return json(res, 401, { error: 'request_authentication_failed' });
      }

      if (url.pathname === '/v1/revoke') {
        if (!exactKeys(payload, [])) return json(res, 400, { error: 'invalid_schema' });
        session.key.fill(0);
        session.replay.clear();
        sessions.delete(clientId);
        commandQueue.length = 0;
        pendingCommands.clear();
        completedResults.clear();
        return json(res, 200, { revoked: true });
      }

      if (url.pathname === '/v1/poll') {
        pruneExpiredCommands();
        if (!exactKeys(payload, [])) return json(res, 400, { error: 'invalid_schema' });
        while (commandQueue.length > 0) {
          const command = commandQueue.shift();
          if (pendingCommands.has(command.commandId) && now() - command.createdAt <= 15_000) {
            return json(res, 200, { commandId: command.commandId, command: command.command });
          }
          pendingCommands.delete(command.commandId);
        }
        return json(res, 200, { command: null });
      }

      if (url.pathname === '/v1/result') {
        pruneExpiredCommands();
        const result = payload?.result;
        if (!exactKeys(payload, ['commandId', 'result']) || typeof payload.commandId !== 'string' ||
            !/^[0-9a-f-]{36}$/i.test(payload.commandId) ||
            !exactKeys(result, ['manufacturer', 'model', 'androidApi', 'openRingVersion', 'accessibilityConnected']) ||
            typeof result.manufacturer !== 'string' || result.manufacturer.length > 48 ||
            typeof result.model !== 'string' || result.model.length > 64 ||
            !Number.isInteger(result.androidApi) || result.androidApi < 1 || result.androidApi > 100 ||
            typeof result.openRingVersion !== 'string' || result.openRingVersion.length > 32 ||
            typeof result.accessibilityConnected !== 'boolean') {
          return json(res, 400, { error: 'invalid_schema' });
        }
        const pending = pendingCommands.get(payload.commandId);
        if (!pending) return json(res, 404, { error: 'unknown_command' });
        if (now() - pending.createdAt > 15_000) {
          pendingCommands.delete(payload.commandId);
          return json(res, 410, { error: 'command_expired' });
        }
        pendingCommands.delete(payload.commandId);
        completedResults.set(payload.commandId, result);
        return json(res, 200, { accepted: true });
      }
      return json(res, 404, { error: 'not_found' });
    } catch (error) {
      return json(res, error.status ?? 500, { error: error.status === 413 ? 'body_too_large' : 'request_failed' });
    }
  });

  return {
    server,
    close: () => new Promise(resolve => {
      clearTimeout(expiryTimer);
      activePairingSecret?.fill(0);
      activePairingSecret = null;
      adminToken.fill(0);
      for (const session of sessions.values()) session.key.fill(0);
      sessions.clear();
      commandQueue.length = 0;
      pendingCommands.clear();
      completedResults.clear();
      server.close(resolve);
    }),
    sessions,
  };
}
