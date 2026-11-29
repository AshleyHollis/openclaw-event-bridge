"""Standalone, outbound-only MCP Events bridge. Python 3.11+, stdlib only."""

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MAX_BODY = 256 * 1024
DEFAULT_TTL = 24 * 60 * 60 * 1000
MAX_TTL = 7 * DEFAULT_TTL
ROTATION_SECONDS = 300
MAX_ATTEMPTS = 8
CALLBACK_TIMEOUT = 10
DELIVERY_RESOLVER_SLOTS = threading.BoundedSemaphore(4)
VERIFICATION_RESOLVER_SLOTS = threading.BoundedSemaphore(4)
DNS_LOOKUP_CODE = "import json,socket,sys; h,p=json.load(sys.stdin); json.dump(socket.getaddrinfo(h,p,type=socket.SOCK_STREAM),sys.stdout)"
FIELDS = {
    "automation.failed": ("instanceId", "automationId", "summary"),
    "job.needs_input": ("instanceId", "projectId", "jobId", "questionId", "question"),
}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def now_iso(seconds=None):
    return datetime.fromtimestamp(time.time() if seconds is None else seconds, timezone.utc).isoformat().replace("+00:00", "Z")


def key_bytes(value):
    if not isinstance(value, str) or not value.startswith("whsec_"):
        raise ValueError("invalid signing secret")
    try:
        decoded = base64.b64decode(value[6:], validate=True)
    except (ValueError, TypeError):
        raise ValueError("invalid signing secret") from None
    if not 24 <= len(decoded) <= 64:
        raise ValueError("invalid signing secret")
    return decoded


def signatures(message_id, timestamp, body, keys):
    signed = f"{message_id}.{timestamp}.".encode() + body
    return " ".join("v1," + base64.b64encode(hmac.digest(key_bytes(key), signed, "sha256")).decode() for key in keys)


def check_url(url):
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("invalid callback URL")
    try:
        parsed = urlsplit(url)
        port = parsed.port or 443
    except ValueError:
        raise ValueError("invalid callback URL") from None
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment or not 1 <= port <= 65535:
        raise ValueError("invalid callback URL")
    return parsed, port


def resolve_callback(host, port, timeout, slots):
    # getaddrinfo cannot be cancelled portably in a Python thread. A bounded
    # subprocess lets a DNS stall be terminated without leaking workers.
    expires = time.monotonic() + timeout
    if timeout <= 0 or not slots.acquire(timeout=timeout):
        raise OSError("callback DNS deadline exceeded")
    try:
        remaining = expires - time.monotonic()
        if remaining <= 0:
            raise OSError("callback DNS deadline exceeded")
        result = subprocess.run([sys.executable, "-I", "-c", DNS_LOOKUP_CODE], input=json.dumps([host, port]),
                                capture_output=True, text=True, timeout=remaining, check=True)
        return [(family, kind, proto, canon, tuple(address)) for family, kind, proto, canon, address in json.loads(result.stdout)]
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        raise OSError("callback DNS failed") from exc
    finally:
        slots.release()


def public_address(address):
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not (not ip.is_global or ip.is_multicast or ip.is_reserved
                or (isinstance(ip, ipaddress.IPv6Address) and (ip not in ipaddress.ip_network("2000::/3")
                    or ip in ipaddress.ip_network("2001::/23") or ip in ipaddress.ip_network("2002::/16"))))


def webhook(url, body, headers, *, verification=False):
    """Resolve each request, reject non-public answers, dial IP while checking TLS hostname."""
    parsed, port = check_url(url)
    deadline = time.monotonic() + CALLBACK_TIMEOUT
    slots = VERIFICATION_RESOLVER_SLOTS if verification else DELIVERY_RESOLVER_SLOTS
    addresses = resolve_callback(parsed.hostname, port, CALLBACK_TIMEOUT, slots)
    if not addresses:
        raise OSError("callback has no addresses")
    for _, _, _, _, addr in addresses:
        if not public_address(addr[0]):
            raise OSError("callback address is not public")
    last = None
    for family, socktype, proto, _, address in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = None
        active = [None]
        active_lock = threading.Lock()
        def interrupt():
            with active_lock:
                if active[0] is not None:
                    try:
                        active[0].shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        timer = threading.Timer(remaining, interrupt)
        try:
            sock = socket.socket(family, socktype, proto)
            with active_lock:
                active[0] = sock
            timer.start()
            sock.settimeout(remaining)
            sock.connect(address)
            with active_lock:
                tls = ssl.create_default_context().wrap_socket(sock, server_hostname=parsed.hostname, do_handshake_on_connect=False)
                active[0] = tls
            tls.do_handshake()
            conn = http.client.HTTPConnection(parsed.hostname, port, timeout=remaining)
            conn.sock = tls
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            # Responses are untrusted; do not buffer arbitrary data.
            data = response.read(4097)
            status = response.status
            conn.close()
            return status, data
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            last = exc
        finally:
            timer.cancel()
            with active_lock:
                if active[0] is not None:
                    active[0].close()
    raise OSError("callback connection failed") from last


def verification_webhook(url, body, headers):
    return webhook(url, body, headers, verification=True)


class Bridge:
    def __init__(self, db_path, config_path, transport=webhook, workers=4):
        self.config_path, self.transport = config_path, transport
        self.verification_transport = verification_webhook if transport is webhook else transport
        self.owner_limit = max(1, workers // 2)
        self.lock = threading.RLock()
        self.condition = threading.Condition(self.lock)
        self.sub_locks = {}
        self.closed = False
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS subscriptions (
          id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, args TEXT NOT NULL,
          url TEXT NOT NULL, secret TEXT NOT NULL, old_secret TEXT, rotation_until REAL,
          expires REAL, active INTEGER NOT NULL, verified_until REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, producer TEXT NOT NULL, body TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS deliveries (
          id TEXT PRIMARY KEY, event_id TEXT NOT NULL, sub_id TEXT NOT NULL,
          state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at REAL NOT NULL,
          UNIQUE(event_id, sub_id));
        CREATE INDEX IF NOT EXISTS deliveries_due ON deliveries(state, next_at);
        """)
        self.db.execute("UPDATE deliveries SET state='pending' WHERE state='inflight'")
        self.db.commit()
        self.threads = [threading.Thread(target=self._worker, daemon=True) for _ in range(workers)]
        for thread in self.threads:
            thread.start()

    def close(self):
        with self.condition:
            self.closed = True
            self.condition.notify_all()
        for thread in self.threads:
            thread.join()
        self.db.close()

    def config(self):
        with open(self.config_path, encoding="utf-8") as f:
            config = json.load(f)
        # A credential can never serve both producers and subscribers.
        tokens = [p["token"] for group in ("producers", "subscribers") for p in config[group]]
        if any(not isinstance(t, str) or len(t) < 32 for t in tokens) or len(set(tokens)) != len(tokens):
            raise ValueError("invalid or reused credential")
        for group in ("producers", "subscribers"):
            ids = [p["id"] for p in config[group]]
            if len(set(ids)) != len(ids) or any(not isinstance(i, str) or not i for i in ids):
                raise ValueError("invalid identity")
            for principal in config[group]:
                for field in ("events", "instances", "projects"):
                    values = principal.get(field)
                    if not isinstance(values, list) or any(not isinstance(v, str) or not v for v in values):
                        raise ValueError("invalid scope")
                if any(name not in FIELDS for name in principal["events"]):
                    raise ValueError("invalid event scope")
        return config

    def authenticate(self, group, token):
        if not isinstance(token, str):
            return None
        for entry in self.config()[group]:
            if hmac.compare_digest(token, entry["token"]):
                return entry
        return None

    def allowed(self, entry, name, args):
        return (name in entry.get("events", []) and args.get("instanceId") in entry.get("instances", [])
                and (name != "job.needs_input" or args.get("projectId") in entry.get("projects", [])))

    def owner_allowed(self, owner, name, args):
        return any(p["id"] == owner and self.allowed(p, name, args) for p in self.config()["subscribers"])

    def sub_lock(self, identity):
        with self.lock:
            return self.sub_locks.setdefault(identity, threading.RLock())

    def definition(self, name):
        args_fields = ["instanceId"] + (["projectId"] if name == "job.needs_input" else [])
        return {"name": name, "description": "OpenClaw " + name, "delivery": ["webhook"],
                "inputSchema": {"type": "object", "properties": {k: {"type": "string"} for k in args_fields}, "required": args_fields, "additionalProperties": False},
                "payloadSchema": {"type": "object", "properties": {"schemaVersion": {"type": "integer", "const": 1}, **{k: {"type": "string"} for k in FIELDS[name]}}, "required": ["schemaVersion", *FIELDS[name]], "additionalProperties": False}}

    def validate_args(self, name, args):
        required = {"instanceId"} | ({"projectId"} if name == "job.needs_input" else set())
        if name not in FIELDS or not isinstance(args, dict) or set(args) != required or any(not isinstance(v, str) or not v or len(v) > 200 for v in args.values()):
            raise ValueError("invalid event or filters")

    def identity(self, owner, name, args, url):
        return "sub_" + hashlib.sha256(canonical([owner, url, name, args]).encode()).hexdigest()

    def subscribe(self, owner, params):
        name, args = params.get("name"), params.get("arguments")
        self.validate_args(name, args)
        if not self.allowed(owner, name, args):
            raise PermissionError("not authorized")
        if params.get("cursor") is not None:
            raise ValueError("replay is not supported")
        delivery = params.get("delivery")
        if not isinstance(delivery, dict) or delivery.get("mode") != "webhook":
            raise ValueError("invalid delivery")
        url, secret = delivery.get("url"), delivery.get("secret")
        check_url(url)
        key_bytes(secret)
        ttl = params.get("ttlMs", DEFAULT_TTL)
        if ttl is not None and (not isinstance(ttl, int) or isinstance(ttl, bool) or ttl < 0):
            raise ValueError("invalid ttlMs")
        expires = None if ttl is None else time.time() + max(60_000, min(ttl, MAX_TTL)) / 1000
        sub_id = self.identity(owner["id"], name, args, url)
        with self.sub_lock(sub_id):
            with self.lock:
                prior = self.db.execute("SELECT * FROM subscriptions WHERE id=?", (sub_id,)).fetchone()
            # A changed secret must prove ownership too. Cache only successful identical verification.
            if not prior or prior["verified_until"] <= time.time() or not hmac.compare_digest(prior["secret"], secret):
                challenge = secrets.token_urlsafe(32)
                body = canonical({"type": "verification", "challenge": challenge}).encode()
                message_id = "verify_" + secrets.token_hex(16)
                timestamp = str(int(time.time()))
                headers = {"Content-Type": "application/json", "webhook-id": message_id, "webhook-timestamp": timestamp,
                           "webhook-signature": signatures(message_id, timestamp, body, [secret]), "X-MCP-Subscription-Id": sub_id}
                try:
                    status, result = self.verification_transport(url, body, headers)
                    answer = json.loads(result)
                    if not 200 <= status < 300 or not isinstance(answer, dict) or not isinstance(answer.get("challenge"), str) or not hmac.compare_digest(answer["challenge"], challenge):
                        raise ValueError("challenge_failed")
                except Exception as exc:
                    raise CallbackError("challenge_failed") from exc
                verified_until = time.time() + 300
            else:
                verified_until = prior["verified_until"]
            old = prior["secret"] if prior and prior["secret"] != secret else (prior["old_secret"] if prior else None)
            rotation = time.time() + ROTATION_SECONDS if prior and prior["secret"] != secret else (prior["rotation_until"] if prior else None)
            with self.condition:
                self.db.execute("""INSERT INTO subscriptions VALUES(?,?,?,?,?,?,?,?,?,?,?)
                  ON CONFLICT(id) DO UPDATE SET secret=excluded.secret,old_secret=excluded.old_secret,
                  rotation_until=excluded.rotation_until,expires=excluded.expires,active=1,verified_until=excluded.verified_until""",
                  (sub_id, owner["id"], name, canonical(args), url, secret, old, rotation, expires, 1, verified_until))
                self.db.commit()
                self.condition.notify_all()
        return {"id": sub_id, "refreshBefore": now_iso(expires) if expires is not None else None, "cursor": None, "truncated": False}

    def unsubscribe(self, owner, params):
        name, args = params.get("name"), params.get("arguments")
        self.validate_args(name, args)
        delivery = params.get("delivery")
        if not isinstance(delivery, dict) or delivery.get("mode") != "webhook":
            raise ValueError("invalid delivery")
        url = delivery.get("url")
        check_url(url)
        sub_id = self.identity(owner["id"], name, args, url)
        with self.sub_lock(sub_id), self.condition:
            self.db.execute("UPDATE subscriptions SET active=0 WHERE id=? AND owner=?", (sub_id, owner["id"]))
            self.db.execute("UPDATE deliveries SET state='cancelled' WHERE sub_id=? AND state IN ('pending','inflight')", (sub_id,))
            self.db.commit()
            self.condition.notify_all()
        return {}

    def publish(self, producer, event):
        if not isinstance(event, dict) or set(event) != {"eventId", "name", "timestamp", "data"}:
            raise ValueError("invalid envelope")
        event_id, name, timestamp, data = event["eventId"], event["name"], event["timestamp"], event["data"]
        if not isinstance(event_id, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}", event_id) is None or name not in FIELDS or not isinstance(data, dict) or set(data) != {"schemaVersion", *FIELDS[name]} or type(data["schemaVersion"]) is not int or data["schemaVersion"] != 1:
            raise ValueError("invalid event")
        if any(not isinstance(data[k], str) or not data[k] or len(data[k]) > (4096 if k in ("question", "summary") else 200) for k in FIELDS[name]):
            raise ValueError("invalid event fields")
        try:
            if not isinstance(timestamp, str) or datetime.fromisoformat(timestamp.replace("Z", "+00:00")).utcoffset() is None:
                raise ValueError()
        except (ValueError, OverflowError):
            raise ValueError("invalid timestamp") from None
        args = {"instanceId": data["instanceId"]}
        if name == "job.needs_input":
            args["projectId"] = data["projectId"]
        if not self.allowed(producer, name, args):
            raise PermissionError("not authorized")
        body = canonical({**event, "cursor": None})
        if len(body.encode()) > MAX_BODY:
            raise ValueError("event too large")
        with self.condition, self.db:
            prior = self.db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
            if prior:
                if prior["producer"] != producer["id"] or prior["body"] != body:
                    raise ValueError("event ID already used")
                return {"accepted": True, "duplicate": True}
            self.db.execute("INSERT INTO events VALUES(?,?,?)", (event_id, producer["id"], body))
            for sub in self.db.execute("SELECT * FROM subscriptions WHERE name=? AND args=? AND active=1 AND (expires IS NULL OR expires>?)", (name, canonical(args), time.time())).fetchall():
                if self.owner_allowed(sub["owner"], name, args):
                    self.db.execute("INSERT INTO deliveries(id,event_id,sub_id,state,next_at) VALUES(?,?,?,'pending',?)", ("del_" + secrets.token_hex(16), event_id, sub["id"], time.time()))
            self.condition.notify_all()
        return {"accepted": True, "duplicate": False}

    def _worker(self):
        while True:
            with self.condition:
                if self.closed:
                    return
                row = self.db.execute("""SELECT * FROM deliveries AS d WHERE d.state='pending' AND d.next_at<=?
                    AND NOT EXISTS (SELECT 1 FROM deliveries AS busy WHERE busy.sub_id=d.sub_id AND busy.state='inflight')
                    AND (SELECT COUNT(*) FROM deliveries AS busy JOIN subscriptions AS bs ON bs.id=busy.sub_id
                         WHERE busy.state='inflight' AND bs.owner=(SELECT owner FROM subscriptions WHERE id=d.sub_id)) < ?
                    ORDER BY d.next_at LIMIT 1""", (time.time(), self.owner_limit)).fetchone()
                if not row:
                    next_row = self.db.execute("""SELECT MIN(next_at) FROM deliveries AS d WHERE d.state='pending'
                        AND NOT EXISTS (SELECT 1 FROM deliveries AS busy WHERE busy.sub_id=d.sub_id AND busy.state='inflight')
                        AND (SELECT COUNT(*) FROM deliveries AS busy JOIN subscriptions AS bs ON bs.id=busy.sub_id
                             WHERE busy.state='inflight' AND bs.owner=(SELECT owner FROM subscriptions WHERE id=d.sub_id)) < ?""", (self.owner_limit,)).fetchone()
                    timeout = max(0.01, next_row[0] - time.time()) if next_row[0] is not None else None
                    self.condition.wait(timeout)
                    continue
                self.db.execute("UPDATE deliveries SET state='inflight' WHERE id=?", (row["id"],))
                self.db.commit()
            with self.sub_lock(row["sub_id"]):
                self._deliver(row)

    def _deliver(self, row):
        with self.lock:
            current = self.db.execute("SELECT * FROM deliveries WHERE id=?", (row["id"],)).fetchone()
            sub = self.db.execute("SELECT * FROM subscriptions WHERE id=?", (row["sub_id"],)).fetchone()
            event = self.db.execute("SELECT body FROM events WHERE id=?", (row["event_id"],)).fetchone()
        if current["state"] != "inflight":
            return
        try:
            eligible = sub and sub["active"] and (sub["expires"] is None or sub["expires"] > time.time()) and self.owner_allowed(sub["owner"], sub["name"], json.loads(sub["args"]))
        except Exception:
            # A transient configuration failure must not silently discard a delivery.
            with self.condition:
                self.db.execute("UPDATE deliveries SET state='pending',next_at=? WHERE id=? AND state='inflight'", (time.time() + 5, row["id"]))
                self.db.commit()
                self.condition.notify_all()
            return
        if not eligible:
            state, next_at = "cancelled", 0
        else:
            body = event["body"].encode()
            timestamp = str(int(time.time()))
            keys = [sub["secret"]]
            if sub["old_secret"] and sub["rotation_until"] and time.time() < sub["rotation_until"]:
                keys.append(sub["old_secret"])
            headers = {"Content-Type": "application/json", "webhook-id": row["event_id"], "webhook-timestamp": timestamp,
                       "webhook-signature": signatures(row["event_id"], timestamp, body, keys), "X-MCP-Subscription-Id": sub["id"]}
            try:
                status, _ = self.transport(sub["url"], body, headers)
            except Exception:
                status = 0
            attempts = row["attempts"] + 1
            terminal = status in (410, 413) or (400 <= status < 500 and status not in (408, 425, 429))
            state = "delivered" if 200 <= status < 300 else ("failed" if terminal or attempts >= MAX_ATTEMPTS else "pending")
            next_at = time.time() + min(300, 2 ** (attempts - 1))
        with self.condition:
            self.db.execute("UPDATE deliveries SET state=?,attempts=attempts+1,next_at=? WHERE id=? AND state='inflight'", (state, next_at, row["id"]))
            self.db.commit()
            self.condition.notify_all()


class CallbackError(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    server_version = "EventBridge/1"

    def log_message(self, format, *args):
        # Request paths and headers may contain private subscription data.
        pass

    def reply(self, status, payload):
        body = canonical(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path not in ("/mcp", "/publish"):
            self.reply(404, {"error": "not found"})
            return
        authorization = self.headers.get("Authorization", "")
        token = authorization[7:] if authorization.startswith("Bearer ") else ""
        try:
            principal = self.server.bridge.authenticate("subscribers" if self.path == "/mcp" else "producers", token)
        except (OSError, ValueError, KeyError, TypeError):
            self.reply(503, {"error": "authorization unavailable"})
            return
        if principal is None:
            self.reply(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0 or length > MAX_BODY:
                self.close_connection = True
                self.reply(413, {"error": "invalid request size"})
                return
            request = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeError):
            self.reply(400, {"error": "invalid JSON"})
            return
        if self.path == "/publish":
            try:
                self.reply(200, self.server.bridge.publish(principal, request))
            except PermissionError:
                self.reply(403, {"error": "not authorized"})
            except (ValueError, TypeError):
                self.reply(400, {"error": "invalid event"})
            except Exception:
                self.reply(503, {"error": "publication unavailable"})
            return
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str) or not isinstance(request.get("params", {}), dict):
            self.reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}})
            return
        request_id = request.get("id")
        method, params = request["method"], request.get("params", {})
        if request_id is None and method.startswith("notifications/"):
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            if method == "initialize":
                version = params.get("protocolVersion", "2025-03-26")
                result = {"protocolVersion": version if version in ("2025-03-26", "2025-06-18", "2025-11-25") else "2025-03-26", "capabilities": {"tools": {}, "events": {}}, "serverInfo": {"name": "openclaw-event-bridge", "version": "1.0.0"}}
            elif method == "server/discover":
                result = {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}, "events": {}}}
            elif method == "tools/list":
                result = {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private"}
            elif method == "ping":
                result = {}
            elif method == "events/list":
                result = {"events": [self.server.bridge.definition(name) for name in FIELDS if name in principal.get("events", [])]}
            elif method == "events/subscribe":
                result = self.server.bridge.subscribe(principal, params)
            elif method == "events/unsubscribe":
                result = self.server.bridge.unsubscribe(principal, params)
            else:
                self.reply(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found"}})
                return
            self.reply(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
        except CallbackError:
            self.reply(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32015, "message": "CallbackEndpointError", "data": {"reason": "challenge_failed"}}})
        except PermissionError:
            self.reply(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32012, "message": "Forbidden"}})
        except (ValueError, TypeError, KeyError):
            self.reply(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid parameters"}})
        except Exception:
            self.reply(200, {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32603, "message": "Internal error"}})


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Run the local OpenClaw Events bridge")
    parser.add_argument("--config", required=True, help="private JSON credentials and scopes")
    parser.add_argument("--database", required=True, help="private SQLite database path")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    bridge = Bridge(args.database, args.config)
    bridge.config()  # Fail closed on invalid or reused credentials at startup.
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.bridge = bridge
    try:
        server.serve_forever()
    finally:
        server.server_close()
        bridge.close()


if __name__ == "__main__":
    main()
