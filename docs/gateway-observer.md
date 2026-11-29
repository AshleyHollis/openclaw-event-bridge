# Read-only Gateway observer

`gateway-adapter.mjs` is an optional separate process. It connects using OpenClaw's published Gateway client and the documented protocol-v4 signed device handshake, requesting only `operator.read`. It watches the Gateway's `cron` events, selects finished failures from an explicit job ID allowlist, and forwards only a generic failure summary, instance ID and automation ID. Raw event content, errors, job snapshots and transcripts are not logged or forwarded. `operator.read` is broader than cron: the Gateway can send other event families to that socket, which the adapter ignores. It has no Gateway mutation or approval interface.

The observer has been exercised against the public `openclaw@2026.9.1` build with source commit `ad6fe23aecb9b833d68139b0ddc9f239b894d2f1`, using the pinned official client and protocol packages at `2026.8.1`. This qualification does not establish compatibility with other releases. For the tested scheduled path the Gateway supplies the automation ID, run start time and duration in milliseconds; the adapter hashes the instance, job and start time with a versioned event type to make a stable event ID, and uses start plus duration for the failure time. This uses the same job/start-time identity pattern as the host's cron execution ID. It cannot distinguish two runs of the same job starting in the same millisecond. Events missing a valid start time or duration are ignored.

## Isolated use

Install Node 24 and run `npm ci --ignore-scripts`. Start the publisher separately and create a private observer config outside the repository:

```json
{
  "instanceId": "test-instance",
  "automationIds": ["synthetic-automation-id"],
  "gatewayUrl": "ws://127.0.0.1:19001",
  "gatewayToken": "replace-with-isolated-gateway-bootstrap-token",
  "bridgeUrl": "http://127.0.0.1:8787/publish",
  "producerToken": "replace-with-separate-bridge-producer-token"
}
```

The Gateway and bridge permit plaintext only on loopback; remote connections require `wss://` and `https://` respectively. Run `node gateway-adapter.mjs /private/observer.json /private/device.json /private/outbox.sqlite`. Supply a fresh Gateway bootstrap token only for initial pairing. After the device token is persisted, remove `gatewayToken` from the observer config and restart; the observer uses the stored read-only device token on later starts. Pairing may need an operator to approve that exact device through OpenClaw's normal device workflow; the observer cannot approve itself. `device.json` stores the device private key and issued token. Restrict that file, its directory, the configuration, SQLite database and SQLite sidecars with operating-system permissions. Do not run two observers sharing the same identity or outbox. Credentials and actual event data must stay outside this repository.

The observer commits a selected event to its local SQLite outbox before attempting the bridge. A bridge outage does not block the Gateway; queued events retry with the same ID and content, including after an observer restart. The bridge must be running with a producer allowlist authorizing the instance and event type. The outbox is not encrypted or bounded, so its storage and monitoring need operator management. A rejected event remains queued for retry; correct the source, producer permissions or bridge before restarting if needed.

The Gateway stream is **best effort**, not a durable feed: the Gateway drops events for slow consumers, and disconnects or observer downtime can lose events before they enter the outbox. Gap and disconnect diagnostics do not reconstruct missed events. This adapter does not poll logs, dashboard queues, GitHub or source state. Receiver-side deduplication remains required after an ambiguous HTTP outcome.

An isolated Windows rehearsal stopped the observer, upgraded a disposable npm installation in place from `2026.9.1` (`ad6fe23aecb9b833d68139b0ddc9f239b894d2f1`) to `2026.9.2` (`3928bad9badfcb6c7d140530435e806fb8092190`), and confirmed that the restarted Gateway retained a synthetic automation that had been created disabled. The rehearsal checked both package integrity receipts and build identities. This is one package-managed upgrade scenario; it did not reproduce an observer incompatibility and is not an automated upgrade gate, an `openclaw update` service migration test, or observer compatibility qualification for `2026.9.2`.

## Runner boundary

No supported independent feed exposing both a durable runner checkpoint and its exact pending question was identified in the available issue and prior spike evidence. The spike used a synthetic job label; it was not a runner. A suitable runner-owned feed needs a persisted transition ID, project and job identities, checkpoint revision, exact question ID and question, and an independent subscriber cursor or durable outbox that can replay until acknowledged. Acknowledgment must not consume or alter the dashboard queue. The bridge can publish `job.needs_input` once such a feed exists; it must not infer it from a transcript, generic blocked status, or an agent turn ending.

At the tested Gateway source commit, its [question manager](https://github.com/openclaw/openclaw/blob/ad6fe23aecb9b833d68139b0ddc9f239b894d2f1/src/gateway/question-manager.ts) explicitly keeps transient questions in memory. That question state does not by itself establish a persisted runner checkpoint or a replayable runner-owned feed.

Codex is one possible runner, but its [rollout policy at revision `eb10d91`](https://github.com/openai/codex/blob/eb10d91e48ccbd0930427461fb392337addb1ac0/codex-rs/rollout/src/policy.rs) classifies `EventMsg::RequestUserInput` as transient. Its active request therefore does not by itself establish the required durable feed. This finding is specific to that revision; the intended runner has not been identified.

## Verification

Run `node --test tests/gateway-adapter.test.mjs` for deterministic selection and outbox restart tests. Set `OPENCLAW_TEST_ENTRY` to the absolute path of the installed pinned `openclaw.mjs`, then run `node --test tests/gateway-host.test.mjs` to exercise a real isolated Gateway failure, bridge outage and recovery. The test checks `dist/build-info.json` for the exact version and commit above, creates synthetic credentials and state, uses loopback only, and deletes its own test state after stopping its children. `OPENCLAW_TEST_PYTHON` selects Python if needed. This test proves source-to-publisher behavior, not a visible Dot message.
