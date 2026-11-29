/** Optional, read-only Gateway observer. It never executes or controls jobs. */
import { createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { GatewayClient } from '@openclaw/gateway-client';

const rawPublicKey = (pem) => createPublicKey(pem).export({ type: 'spki', format: 'der' }).subarray(-32);
const bounded = (s) => typeof s === 'string' && s.length > 0 && s.length <= 200;

export function eventFromCron(instanceId, automationIds, frame) {
  const p = frame?.payload;
  if (frame?.event !== 'cron' || !p || p.action !== 'finished' ||
      (p.status !== 'error' && p.completionStatus !== 'failed') ||
      !bounded(instanceId) || !bounded(p.jobId) || !automationIds.includes(p.jobId) ||
      !Number.isSafeInteger(p.runAtMs) || p.runAtMs <= 0 ||
      !Number.isSafeInteger(p.durationMs) || p.durationMs < 0 ||
      !Number.isSafeInteger(p.runAtMs + p.durationMs)) return null;
  const time = new Date(p.runAtMs + p.durationMs);
  if (Number.isNaN(time.valueOf())) return null;
  const identity = JSON.stringify(['gateway-cron-failure-v1', instanceId, p.jobId, p.runAtMs]);
  return {
    eventId: 'evt_' + createHash('sha256').update(identity).digest('hex'),
    name: 'automation.failed', timestamp: time.toISOString(),
    data: { schemaVersion: 1, instanceId, automationId: p.jobId, summary: 'Automation failed' },
  };
}

function localOrSecure(url, ws = false) {
  const u = new URL(url);
  const loopback = ['127.0.0.1', '[::1]', 'localhost'].includes(u.hostname);
  if (u.username || u.password || u.hash || !(u.protocol === (ws ? 'wss:' : 'https:') ||
      (loopback && u.protocol === (ws ? 'ws:' : 'http:')))) throw new Error('endpoint must use TLS or loopback');
  return u;
}

export class Outbox {
  constructor(path, send, report = () => {}) {
    this.db = new DatabaseSync(path);
    this.db.exec('PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS pending (id TEXT PRIMARY KEY, body TEXT NOT NULL)');
    this.send = send; this.report = report; this.timer = null; this.running = false; this.closed = false; this.failures = 0;
  }
  add(event) {
    this.db.prepare('INSERT OR IGNORE INTO pending VALUES (?, ?)').run(event.eventId, JSON.stringify(event));
    this.wake(0);
  }
  wake(delay) {
    if (this.closed || this.running || this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; void this.drain(); }, delay);
  }
  async drain() {
    if (this.closed || this.running) return;
    this.running = true;
    try {
      while (!this.closed) {
        const row = this.db.prepare('SELECT id, body FROM pending ORDER BY rowid LIMIT 1').get();
        if (!row) { this.failures = 0; break; }
        try {
          await this.send(row.body);
          this.db.prepare('DELETE FROM pending WHERE id=?').run(row.id);
          this.failures = 0;
        } catch {
          this.failures++;
          this.report('Bridge unavailable or rejected an event; retained for retry.');
          break;
        }
      }
    } finally {
      this.running = false;
      if (!this.closed && this.failures) this.wake(Math.min(60000, 1000 * 2 ** Math.min(this.failures - 1, 6)));
    }
  }
  async close() {
    this.closed = true;
    if (this.timer) clearTimeout(this.timer);
    while (this.running) await new Promise(resolve => setTimeout(resolve, 10));
    this.db.close();
  }
}

function identityAt(path) {
  let identity;
  try { identity = JSON.parse(readFileSync(path, 'utf8')); }
  catch (e) {
    if (e.code !== 'ENOENT') throw e;
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
    identity = { deviceId: createHash('sha256').update(rawPublicKey(publicKeyPem)).digest('hex'),
      publicKeyPem, privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
    writeFileSync(path, JSON.stringify(identity), { flag: 'wx', mode: 0o600 });
  }
  if (!identity.deviceId || !identity.publicKeyPem || !identity.privateKeyPem ||
      createHash('sha256').update(rawPublicKey(identity.publicKeyPem)).digest('hex') !== identity.deviceId) throw new Error('invalid device identity');
  return identity;
}

export function startObserver(config, paths, report = console.error) {
  if (!bounded(config.instanceId) || !Array.isArray(config.automationIds) || !config.automationIds.length ||
      config.automationIds.some(id => !bounded(id)) || !bounded(config.producerToken)) throw new Error('invalid adapter configuration');
  const gateway = localOrSecure(config.gatewayUrl, true);
  const bridge = localOrSecure(config.bridgeUrl);
  if (bridge.pathname !== '/publish' || bridge.search) throw new Error('bridge URL must end at /publish');
  const identity = identityAt(paths.identity);
  if (!config.gatewayToken && !config.deviceToken && !identity.deviceToken) throw new Error('Gateway credential missing');
  const outbox = new Outbox(paths.outbox, async body => {
    const response = await fetch(bridge, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
      headers: { authorization: 'Bearer ' + config.producerToken, 'content-type': 'application/json' }, body });
    if (!response.ok) throw new Error('publish rejected');
  }, report);
  const client = new GatewayClient({ url: gateway.href, token: (identity.deviceToken || config.deviceToken) ? undefined : config.gatewayToken, deviceToken: config.deviceToken,
    clientName: 'cli', mode: 'cli', role: 'operator', scopes: ['operator.read'], minProtocol: 4, maxProtocol: 4,
    deviceIdentity: identity,
    hostDeps: {
      signDevicePayload: (pem, payload) => sign(null, Buffer.from(payload), pem).toString('base64url'),
      publicKeyRawBase64UrlFromPem: pem => rawPublicKey(pem).toString('base64url'),
      loadDeviceAuthToken: () => identity.deviceToken ? { token: identity.deviceToken, scopes: ['operator.read'] } : null,
      storeDeviceAuthToken: ({ token, scopes }) => {
        if (scopes.length !== 1 || scopes[0] !== 'operator.read') throw new Error('unexpected device scopes');
        identity.deviceToken = token;
        const tmp = paths.identity + '.tmp';
        writeFileSync(tmp, JSON.stringify(identity), { mode: 0o600 });
        renameSync(tmp, paths.identity);
      },
    },
    onHelloOk: hello => {
      if (hello.auth.scopes.length !== 1 || hello.auth.scopes[0] !== 'operator.read' || !hello.features.events.includes('cron')) {
        report('Gateway did not grant read scope or advertise cron events.'); client.stop();
      } else report('Gateway observer connected with read scope.');
    },
    onEvent: frame => {
      const event = eventFromCron(config.instanceId, config.automationIds, frame);
      if (event) { try { outbox.add(event); } catch { report('Could not persist Gateway event.'); } }
    },
    onGap: () => report('Gateway event sequence gap; missed events cannot be recovered from this stream.'),
    onClose: () => report('Gateway disconnected; events during disconnect cannot be recovered from this stream.'),
    onConnectError: () => report('Gateway connection failed; check isolated endpoint and pairing.'),
  });
  outbox.wake(0); client.start();
  return { async stop() { await client.stopAndWait(); await outbox.close(); } };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    if (process.argv.length !== 5) throw new Error('usage: node gateway-adapter.mjs CONFIG IDENTITY OUTBOX');
    const observer = startObserver(JSON.parse(readFileSync(process.argv[2], 'utf8')), { identity: process.argv[3], outbox: process.argv[4] });
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => { void observer.stop().then(() => process.exit(0)); });
  } catch { console.error('Gateway adapter configuration or state is invalid.'); process.exitCode = 1; }
}
