import { strict as assert } from 'node:assert';
import { lstat, mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { test } from 'node:test';
import { eventFromCron, Outbox } from '../gateway-adapter.mjs';

const frame = { event: 'cron', payload: { action: 'finished', status: 'error', jobId: 'job-1',
  runAtMs: 1800000000000, durationMs: 42000, error: 'secret error', summary: 'private summary' } };

test('selects allowed terminal failures and makes a stable, minimal envelope', () => {
  const event = eventFromCron('instance-1', ['job-1'], frame);
  assert.match(event.eventId, /^evt_[a-f0-9]{64}$/);
  assert.deepEqual(event, eventFromCron('instance-1', ['job-1'], frame));
  assert.notEqual(event.eventId, eventFromCron('instance-2', ['job-1'], frame).eventId);
  assert.notEqual(event.eventId, eventFromCron('instance-1', ['job-1'], { ...frame, payload: { ...frame.payload, runAtMs: frame.payload.runAtMs + 1 } }).eventId);
  assert.equal(event.timestamp, '2027-01-15T08:00:42.000Z');
  assert.deepEqual(event.data, { schemaVersion: 1, instanceId: 'instance-1', automationId: 'job-1', summary: 'Automation failed' });
  assert(!JSON.stringify(event).includes('secret'));
  assert.equal(eventFromCron('instance-1', ['other'], frame), null);
  assert.equal(eventFromCron('instance-1', ['job-1'], { ...frame, payload: { ...frame.payload, action: 'started' } }), null);
  assert.equal(eventFromCron('instance-1', ['job-1'], { ...frame, payload: { ...frame.payload, status: 'ok' } }), null);
  assert.equal(eventFromCron('instance-1', ['job-1'], { ...frame, payload: { ...frame.payload, runAtMs: null } }), null);
  for (const durationMs of [undefined, null, -1, 1.5, Number.MAX_SAFE_INTEGER]) {
    assert.equal(eventFromCron('instance-1', ['job-1'], { ...frame, payload: { ...frame.payload, durationMs } }), null);
  }
  assert.equal(eventFromCron('instance-1', ['job-1'], { ...frame, payload: { ...frame.payload, durationMs: 0 } }).timestamp, '2027-01-15T08:00:00.000Z');
  assert(eventFromCron('instance-1', ['job-1'], { ...frame, payload: { ...frame.payload, status: 'ok', completionStatus: 'failed' } }));
});

test('outbox survives an unavailable bridge and restart; duplicate intake keeps one event', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gateway-outbox-'));
  const file = join(dir, 'outbox.sqlite');
  const event = eventFromCron('instance-1', ['job-1'], frame);
  let attempts = 0;
  const first = new Outbox(file, async () => { attempts++; throw new Error('offline'); });
  first.add(event); first.add(event);
  await first.drain();
  assert.equal(attempts, 1);
  await first.close();
  const sent = [];
  const second = new Outbox(file, async body => sent.push(JSON.parse(body)));
  await second.drain();
  assert.deepEqual(sent, [event]);
  await second.close();
  const third = new Outbox(file, async () => assert.fail('already sent'));
  await third.drain();
  await third.close();
  const info = await lstat(dir), actual = await realpath(dir), temp = await realpath(tmpdir());
  if (info.isSymbolicLink() || dirname(actual) !== temp || !basename(actual).startsWith('gateway-outbox-')) {
    throw new Error('refusing to remove an unexpected test directory');
  }
  await rm(actual, { recursive: true, force: true });
});
