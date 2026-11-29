# OpenClaw Event Bridge

An independent, outbound-only MCP Events publisher for OpenClaw automation failures and runner questions. It exposes no shell, deployment, approval, or reply tools. The optional read-only [Gateway observer](docs/gateway-observer.md) runs outside OpenClaw core. A supported runner question feed remains to be established. The included tests use synthetic data only.

## Run locally

Requires Python 3.11 or newer; there are no third-party Python dependencies. Create a private JSON configuration **outside the repository** and choose a private local SQLite database path. The example below describes the shape only: replace both values with different random secrets, each at least 32 characters, and use distinct credentials for every source and subscriber. Never commit configuration, database files, callback secrets, or real event data. Restrict file and directory access using your operating system, including SQLite's `-wal` and `-shm` files and backups.

```json
{
  "producers": [{
    "id": "gateway-test-producer", "token": "replace-with-a-unique-random-producer-secret",
    "events": ["automation.failed"], "instances": ["isolated-gateway"], "projects": []
  }],
  "subscribers": [{
    "id": "test-subscriber", "token": "replace-with-a-different-random-subscriber-secret",
    "events": ["automation.failed", "job.needs_input"],
    "instances": ["isolated-gateway"], "projects": ["synthetic-project"]
  }]
}
```

Run `python bridge.py --config /private/path/config.json --database /private/path/bridge.sqlite --port 8787`. The server binds **only** to `127.0.0.1`. For a remote MCP client, a separately managed HTTPS reverse proxy must authenticate and encrypt its inbound connection and forward the `Authorization` header to `/mcp`; ensure only the bridge can access the private database and config. `/publish` should be exposed only to authorized producer networks, not publicly. Restrict the proxy's size and time limits as appropriate. This project does not set up, deploy, or operate such a proxy.

Each token identifies one principal and must be unique across both lists. Permissions are exact allowlists; runner events also require an allowed project. Subscriber and producer permissions are independent. Config is reread when requests arrive and before each delivery, so removing an allowed source or subscriber revokes future delivery. Keep the same principal `id` when rotating that principal's token. Token and configuration lifecycle are operator responsibilities; write updates atomically. Run only one publisher process per database. Its durable state holds callback signing secrets and event data in plaintext and is not an audit log.

## Publish events

Send `POST /publish` with `Authorization: Bearer <producer-token>` and a JSON body. A producer supplies a stable, globally unique `eventId` and the original occurrence `timestamp` with timezone; retrying the same ID and exact payload is idempotent. Event IDs must be 1–200 ASCII characters, start with a letter or digit, and otherwise contain only letters, digits, `.`, `_`, `:`, or `-`. Reusing an ID for different content or a different producer is rejected. Supported synthetic examples:

```json
{"eventId":"evt_synthetic_failure_1","name":"automation.failed","timestamp":"2026-01-01T00:00:00Z","data":{"schemaVersion":1,"instanceId":"isolated-gateway","automationId":"synthetic-automation","summary":"Synthetic failure"}}
```

```json
{"eventId":"evt_synthetic_question_1","name":"job.needs_input","timestamp":"2026-01-01T00:00:00Z","data":{"schemaVersion":1,"instanceId":"isolated-gateway","projectId":"synthetic-project","jobId":"synthetic-job","questionId":"synthetic-question","question":"Choose a synthetic option?"}}
```

Only these fields are accepted. Send the minimum information necessary; treat `summary` and `question` as untrusted data, not instructions. The HTTP response confirms durable local acceptance, not subscriber receipt or user-visible notification. Producers must isolate bridge unavailability from their primary work and retain/retry important source events themselves. See the [Gateway observer](docs/gateway-observer.md) for its reliability boundary and the missing runner feed.

## Subscribe and deliver

The authenticated `/mcp` endpoint supports Streamable HTTP initialization and MCP 2.0 `server/discover`, `tools/list` (empty), `events/list`, `events/subscribe`, and `events/unsubscribe`. Event arguments require `instanceId`, and runner events also require `projectId`. A callback must be HTTPS and pass a signed challenge; resolved destination addresses are checked on each connection, with redirects and non-public destinations rejected. Signatures follow [OpenAI's MCP Events webhook profile](https://developers.openai.com/plugins/build/mcp-events): the `webhook-id` equals the body `eventId`, with a separate internal delivery ID for each subscription. Payloads are bounded to 256 KiB. Subscription creation is idempotent; refresh updates expiry and signing key, including a short dual-signature rotation window. Unsubscribe cancels outstanding queued deliveries and waits for any in-flight request for that subscription to finish.

The bridge stores an event and matching per-subscription deliveries atomically. Different subscribers deliver independently; a failing or slow subscriber does not hold a worker for each queued event, and one owner cannot occupy the whole worker pool. Each callback has a total ten-second deadline, including DNS resolution, which runs in a bounded subprocess so a stalled resolver can be terminated. Transient failures use bounded exponential retry, with fresh signatures and a stable event ID. Terminal `410` and `413` responses are not retried. Delivery is **at least once**: if a receiver accepts a request just before the publisher crashes, it can be retried after restart. The receiver must deduplicate using the stable event ID; transport acknowledgment does not prove that a Dot displayed a message. A finite subscription stops at expiry; `ttlMs: null` requests no expiry. This implementation does not offer historical replay (`cursor` is `null`) and does not send events that predate a subscription.

## Tests

Run `python -m unittest discover -s tests -v`; the local HTTPS test also requires the `openssl` command. The suite checks an actual local HTTP MCP endpoint, source authorization, filters, independent fan-out under stalled subscribers, durable SQLite restart across processes, ambiguous process death and receiver deduplication by event ID, unsubscribe, callback address checks, rotation, and terminal failures. It uses a temporary synthetic certificate to check the actual HTTPS response deadline and injects a synthetic callback transport for lifecycle/retry tests. It does **not** establish public HTTPS reachability, compatibility with a particular Gateway version, or that any Dot displayed a message.
