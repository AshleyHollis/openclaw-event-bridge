// Opt-in integration: OPENCLAW_TEST_ENTRY is the installed, pinned openclaw.mjs.
import { strict as assert } from 'node:assert';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { lstat, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { GatewayClient } from '@openclaw/gateway-client';
import { startObserver } from '../gateway-adapter.mjs';

const entry = process.env.OPENCLAW_TEST_ENTRY;
const python = process.env.OPENCLAW_TEST_PYTHON || 'python';
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function port() { return await new Promise((r, j) => { const s = net.createServer(); s.on('error', j); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); }); }
async function until(fn, ms = 60000) { const end = Date.now() + ms; do { const result = await fn(); if (result) return result; await sleep(250); } while (Date.now() < end); throw new Error('integration timed out'); }
function secret() { return randomBytes(32).toString('base64url'); }

test('pinned Gateway failure reaches publisher after outage', { skip: !entry, timeout: 180000 }, async () => {
  const build = JSON.parse(await readFile(join(dirname(entry), 'dist', 'build-info.json'), 'utf8'));
  assert.equal(build.version, '2026.9.1');
  assert.equal(build.commit, 'ad6fe23aecb9b833d68139b0ddc9f239b894d2f1');
  const root = await mkdtemp(join(tmpdir(), 'openclaw-gateway-proof-'));
  const gatewayPort = await port(), bridgePort = await port();
  const token = secret(), producer = secret(), subscriber = secret();
  const configFile = join(root, 'gateway.json'), dbFile = join(root, 'bridge.sqlite');
  await writeFile(configFile, JSON.stringify({ gateway: { mode: 'local', bind: 'loopback', auth: { mode: 'token', token } }, agents: { defaults: { workspace: join(root, 'workspace') } } }));
  const env = Object.fromEntries(['PATH', 'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PATHEXT', 'COMSPEC'].filter(k => process.env[k]).map(k => [k, process.env[k]]));
  Object.assign(env, { OPENCLAW_HOME: root, OPENCLAW_STATE_DIR: join(root, 'state'), OPENCLAW_CONFIG_PATH: configFile,
    OPENCLAW_AGENT_DIR: join(root, 'agent'), OPENCLAW_GATEWAY_TOKEN: token, OPENCLAW_DISABLE_BONJOUR: '1',
    OPENCLAW_EXEC_SHELL_SNAPSHOT: '0', OPENCLAW_NO_RESPAWN: '1', OPENCLAW_SKIP_CHANNELS: '1' });
  const children = [], closures = new Map();
  let spawnFailed = false;
  const run = (bin, args, options) => {
    const child = spawn(bin, args, { windowsHide: true, ...options });
    child.on('error', () => { spawnFailed = true; });
    closures.set(child, new Promise(r => child.once('close', r)));
    children.push(child);
    return child;
  };
  const waitUntil = fn => until(() => {
    if (spawnFailed) throw new Error('isolated child process failed to start');
    return fn();
  });
  function cli(args) { return new Promise((yes, no) => {
    const child = run(process.execPath, [entry, ...args, '--port', String(gatewayPort)], { env, stdio: ['ignore', 'pipe', 'ignore'] });
    let output = ''; child.stdout.on('data', data => output += data); child.on('error', no);
    child.on('close', code => code === 0 ? yes(output) : no(new Error('isolated Gateway CLI failed')));
  }); }
  let observer, helper;
  try {
    run(process.execPath, [entry, 'gateway', '--bind', 'loopback', '--port', String(gatewayPort)], { env, stdio: 'ignore' });
    let ready = false;
    helper = new GatewayClient({ url: `ws://127.0.0.1:${gatewayPort}`, token, onHelloOk: () => { ready = true; }, onConnectError: () => {} });
    helper.start(); await waitUntil(() => ready); await helper.stopAndWait();
    const output = await cli(['automations', 'add', '--at', '5m', '--name', 'synthetic-failure', '--command-argv', JSON.stringify([process.execPath, '-e', 'process.exit(7)']), '--no-deliver', '--json']);
    const job = JSON.parse(output.slice(output.indexOf('{'))); const jobId = job.id ?? job.job?.id;
    assert(jobId);
    let connected = false, retained = false;
    observer = startObserver({ instanceId: 'test-instance', automationIds: [jobId], gatewayUrl: `ws://127.0.0.1:${gatewayPort}`,
      gatewayToken: token, bridgeUrl: `http://127.0.0.1:${bridgePort}/publish`, producerToken: producer },
    { identity: join(root, 'identity.json'), outbox: join(root, 'outbox.sqlite') }, message => {
      if (message === 'Gateway observer connected with read scope.') connected = true;
      if (message.includes('retained for retry')) retained = true;
    });
    await waitUntil(() => connected);
    await cli(['automations', 'run', jobId]);
    await waitUntil(() => retained);
    // Verify the Gateway still serves its own jobs while the publisher is down.
    assert((await cli(['automations', 'list', '--json'])).includes(jobId));
    const bridgeConfig = join(root, 'bridge.json');
    await writeFile(bridgeConfig, JSON.stringify({ producers: [{ id: 'synthetic', token: producer, events: ['automation.failed'], instances: ['test-instance'], projects: [] }],
      subscribers: [{ id: 'synthetic', token: subscriber, events: ['automation.failed'], instances: ['test-instance'], projects: [] }] }));
    run(python, [resolve('bridge.py'), '--config', bridgeConfig, '--database', dbFile, '--port', String(bridgePort)], { stdio: 'ignore' });
    const received = await waitUntil(() => {
      let db;
      try { db = new DatabaseSync(dbFile, { readOnly: true }); return db.prepare('SELECT body FROM events').get()?.body; }
      catch { return null; } finally { db?.close(); }
    });
    const event = JSON.parse(received);
    assert.match(event.eventId, /^evt_[a-f0-9]{64}$/);
    assert.deepEqual(event.data, { schemaVersion: 1, instanceId: 'test-instance', automationId: jobId, summary: 'Automation failed' });
    assert.equal(event.name, 'automation.failed');
  } finally {
    if (observer) await observer.stop();
    if (helper) await helper.stopAndWait();
    for (const child of children) if (child.pid && child.exitCode === null && child.signalCode === null) child.kill();
    await Promise.all(closures.values());
    const info = await lstat(root);
    const actualRoot = await realpath(root), actualTemp = await realpath(tmpdir());
    if (info.isSymbolicLink() || dirname(actualRoot) !== actualTemp || !basename(actualRoot).startsWith('openclaw-gateway-proof-')) {
      throw new Error('refusing to remove an unexpected test directory');
    }
    await rm(actualRoot, { recursive: true, force: true });
  }
});
