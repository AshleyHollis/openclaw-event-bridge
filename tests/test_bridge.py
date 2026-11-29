import base64
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bridge
from bridge import Bridge, Handler, ThreadingHTTPServer, signatures, webhook

PRODUCER = "producer-" + "p" * 40
SUBSCRIBER = "subscriber-" + "s" * 40
SECRET = "whsec_" + base64.b64encode(b"a" * 32).decode()
OTHER_SECRET = "whsec_" + base64.b64encode(b"b" * 32).decode()


def config():
    scope = {"instances": ["test-gateway", "wrong-gateway"], "projects": ["test-project", "wrong-project"], "events": ["automation.failed", "job.needs_input"]}
    return {"producers": [{"id": "producer", "token": PRODUCER, **scope}], "subscribers": [{"id": "subscriber", "token": SUBSCRIBER, **scope}]}


def event(event_id="evt_test_001", instance="test-gateway"):
    return {"eventId": event_id, "name": "automation.failed", "timestamp": "2026-01-01T00:00:00Z", "data": {"schemaVersion": 1, "instanceId": instance, "automationId": "synthetic", "summary": "Synthetic failure"}}


class Receiver:
    def __init__(self):
        self.calls = []
        self.displayed = set()
        self.status = {}
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self, url, body, headers):
        obj = json.loads(body)
        if obj.get("type") == "verification":
            expected = signatures(headers["webhook-id"], headers["webhook-timestamp"], body, [SECRET])
            if expected not in headers["webhook-signature"]:
                expected = signatures(headers["webhook-id"], headers["webhook-timestamp"], body, [OTHER_SECRET])
                assert expected in headers["webhook-signature"]
            return 200, json.dumps({"challenge": obj["challenge"]}).encode()
        assert headers["webhook-id"] == obj["eventId"]
        self.calls.append((url, obj["eventId"], headers))
        if url.endswith("/blocked") or "/blocked-" in url:
            self.entered.set()
            self.release.wait(5)
        status = self.status.get(url, 200)
        if status == 200:
            self.displayed.add((url, obj["eventId"]))
        return status, b""


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition was not met")


class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.temp.name) / "state.sqlite")
        self.cfg = str(Path(self.temp.name) / "config.json")
        Path(self.cfg).write_text(json.dumps(config()), encoding="utf-8")
        self.receiver = Receiver()
        self.bridge = Bridge(self.db, self.cfg, transport=self.receiver)
        self.producer = self.bridge.authenticate("producers", PRODUCER)
        self.subscriber = self.bridge.authenticate("subscribers", SUBSCRIBER)

    def tearDown(self):
        self.receiver.release.set()
        self.bridge.close()
        self.temp.cleanup()

    def subscription(self, url="https://callbacks.example.net/ok", instance="test-gateway", secret=SECRET, ttl=None):
        return {"name": "automation.failed", "arguments": {"instanceId": instance}, "delivery": {"mode": "webhook", "url": url, "secret": secret}, "ttlMs": ttl}

    def test_scope_configuration_fails_closed(self):
        for group in ("producers", "subscribers"):
            for field, value in (("instances", "test-gateway"), ("projects", "test-project"), ("events", "automation.failed"), ("instances", [""]), ("events", ["unknown.event"])):
                invalid = config()
                invalid[group][0][field] = value
                Path(self.cfg).write_text(json.dumps(invalid), encoding="utf-8")
                with self.subTest(group=group, field=field, value=value):
                    with self.assertRaises(ValueError):
                        self.bridge.authenticate(group, invalid[group][0]["token"])

    def test_fanout_is_independent_and_unsubscribe_stops_delivery(self):
        blocked = self.subscription("https://callbacks.example.net/blocked")
        normal = self.subscription()
        other = self.subscription("https://callbacks.example.net/wrong", "wrong-gateway")
        self.bridge.subscribe(self.subscriber, blocked)
        self.bridge.subscribe(self.subscriber, normal)
        self.bridge.subscribe(self.subscriber, other)
        self.bridge.publish(self.producer, event())
        self.assertTrue(self.receiver.entered.wait(2))
        wait_for(lambda: (normal["delivery"]["url"], "evt_test_001") in self.receiver.displayed)
        self.assertFalse(any(url.endswith("/wrong") for url, _, _ in self.receiver.calls))
        # More queued events than workers must not monopolize the pool on one lock.
        for i in range(8):
            self.bridge.publish(self.producer, event("evt_backlog_" + str(i)))
        wait_for(lambda: (normal["delivery"]["url"], "evt_backlog_7") in self.receiver.displayed)
        self.receiver.release.set()
        self.bridge.unsubscribe(self.subscriber, normal)
        self.bridge.unsubscribe(self.subscriber, normal)
        self.bridge.publish(self.producer, event("evt_test_002"))
        wait_for(lambda: (blocked["delivery"]["url"], "evt_test_002") in self.receiver.displayed)
        self.assertNotIn((normal["delivery"]["url"], "evt_test_002"), self.receiver.displayed)

    def test_one_owner_cannot_occupy_all_delivery_workers(self):
        other_token = "other-" + "o" * 40
        cfg = config()
        cfg["subscribers"].append({**cfg["subscribers"][0], "id": "other", "token": other_token})
        Path(self.cfg).write_text(json.dumps(cfg), encoding="utf-8")
        for i in range(4):
            self.bridge.subscribe(self.subscriber, self.subscription(f"https://callbacks.example.net/blocked-{i}"))
        self.bridge.publish(self.producer, event())
        self.assertTrue(self.receiver.entered.wait(2))
        # Allow all currently eligible workers to claim their deliveries.
        time.sleep(0.2)
        other = self.bridge.authenticate("subscribers", other_token)
        self.bridge.subscribe(other, self.subscription("https://callbacks.example.net/healthy"))
        self.bridge.publish(self.producer, event("evt_second"))
        wait_for(lambda: ("https://callbacks.example.net/healthy", "evt_second") in self.receiver.displayed, timeout=2)

    def test_idempotency_rotation_revocation_and_terminal_failure(self):
        params = self.subscription()
        one = self.bridge.subscribe(self.subscriber, params)
        two = self.bridge.subscribe(self.subscriber, params)
        self.assertEqual(one["id"], two["id"])
        rotated = self.subscription(secret=OTHER_SECRET)
        self.assertEqual(one["id"], self.bridge.subscribe(self.subscriber, rotated)["id"])
        self.receiver.status[params["delivery"]["url"]] = 410
        self.bridge.publish(self.producer, event())
        self.assertTrue(self.bridge.publish(self.producer, event())["duplicate"])
        with self.assertRaises(ValueError):
            self.bridge.publish(self.producer, event(instance="wrong-gateway"))
        wait_for(lambda: len(self.receiver.calls) == 1)
        wait_for(lambda: self.bridge.db.execute("SELECT state FROM deliveries").fetchone()[0] == "failed")
        headers = self.receiver.calls[0][2]
        self.assertEqual(len(headers["webhook-signature"].split()), 2)
        cfg = config()
        cfg["subscribers"][0]["instances"] = ["wrong-gateway"]
        Path(self.cfg).write_text(json.dumps(cfg), encoding="utf-8")
        self.bridge.publish(self.producer, event("evt_test_002"))
        self.assertEqual(self.bridge.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 1)

    def test_crash_after_acceptance_retries_same_identity(self):
        self.bridge.close()
        self.bridge = Bridge(self.db, self.cfg, transport=self.receiver, workers=0)
        self.bridge.subscribe(self.subscriber, self.subscription())
        self.bridge.publish(self.producer, event())
        self.bridge.close()
        marker = str(Path(self.temp.name) / "receiver.json")
        crash = Path(__file__).with_name("crash_receiver.py")
        proc = subprocess.run([sys.executable, str(crash), self.db, self.cfg, marker], timeout=15)
        self.assertEqual(proc.returncode, 17)
        self.assertEqual(json.loads(Path(marker).read_text(encoding="utf-8")), ["evt_test_001"])
        self.bridge = Bridge(self.db, self.cfg, transport=self.receiver)
        wait_for(lambda: len(self.receiver.calls) == 1)
        # A real receiver must deduplicate the stable event ID after an ambiguous crash.
        displayed = set(json.loads(Path(marker).read_text(encoding="utf-8")))
        displayed.update(event_id for _, event_id, _ in self.receiver.calls)
        self.assertEqual(displayed, {"evt_test_001"})
        wait_for(lambda: self.bridge.db.execute("SELECT state FROM deliveries").fetchone()[0] == "delivered")

    def test_project_filter_and_authorization(self):
        params = {"name": "job.needs_input", "arguments": {"instanceId": "test-gateway", "projectId": "wrong-project"}, "delivery": {"mode": "webhook", "url": "https://callbacks.example.net/jobs", "secret": SECRET}}
        self.bridge.subscribe(self.subscriber, params)
        job = {"eventId": "evt_job_001", "name": "job.needs_input", "timestamp": "2026-01-01T00:00:00Z", "data": {"schemaVersion": 1, "instanceId": "test-gateway", "projectId": "test-project", "jobId": "job-synthetic", "questionId": "question-synthetic", "question": "Choose a synthetic option?"}}
        self.bridge.publish(self.producer, job)
        self.assertEqual(self.bridge.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0], 0)
        job["eventId"] = "evt_job_002"
        job["data"]["instanceId"] = "unapproved-instance"
        with self.assertRaises(PermissionError):
            self.bridge.publish(self.producer, job)

    def test_callback_rejects_private_dns_before_connecting(self):
        with patch("socket.socket") as dial:
            with self.assertRaises(OSError):
                webhook("https://localhost/", b"{}", {})
            dial.assert_not_called()

    def test_dns_timeout_terminates_resolver_process(self):
        started = time.monotonic()
        with patch("bridge.DNS_LOOKUP_CODE", "import time; time.sleep(10)"):
            with self.assertRaises(OSError):
                bridge.resolve_callback("example.invalid", 443, 0.4, threading.BoundedSemaphore(1))
        self.assertLess(time.monotonic() - started, 2)

    def test_verification_dns_cannot_consume_delivery_capacity(self):
        entered = threading.Event()
        release = threading.Event()
        lock = threading.Lock()
        count = [0]
        address = json.dumps([[socket.AF_INET, socket.SOCK_STREAM, 6, "", ["93.184.216.34", 443]]])
        def resolver(args, **kwargs):
            host, _ = json.loads(kwargs["input"])
            if host == "slow.example":
                with lock:
                    count[0] += 1
                    if count[0] == 4:
                        entered.set()
                release.wait(3)
            return subprocess.CompletedProcess(args, 0, stdout=address, stderr="")
        def slow():
            bridge.resolve_callback("slow.example", 443, 3, bridge.VERIFICATION_RESOLVER_SLOTS)
        threads = [threading.Thread(target=slow) for _ in range(4)]
        try:
            with patch("bridge.subprocess.run", side_effect=resolver):
                for thread in threads:
                    thread.start()
                self.assertTrue(entered.wait(2))
                self.assertTrue(bridge.resolve_callback("healthy.example", 443, 0.5, bridge.DELIVERY_RESOLVER_SLOTS))
        finally:
            release.set()
            for thread in threads:
                thread.join(3)
        with patch("bridge.resolve_callback", side_effect=OSError) as resolve:
            with self.assertRaises(OSError):
                bridge.verification_webhook("https://example.net/", b"{}", {})
            self.assertIs(resolve.call_args.args[3], bridge.VERIFICATION_RESOLVER_SLOTS)
            with self.assertRaises(OSError):
                webhook("https://example.net/", b"{}", {})
            self.assertIs(resolve.call_args.args[3], bridge.DELIVERY_RESOLVER_SLOTS)

    def test_https_response_trickle_hits_total_deadline(self):
        openssl = shutil.which("openssl")
        if not openssl and os.name == "nt":
            openssl = r"C:\Program Files\Git\usr\bin\openssl.exe"
        self.assertTrue(openssl and Path(openssl).is_file(), "openssl is required for the local HTTPS test")
        cert = Path(self.temp.name) / "test-cert.pem"
        key = Path(self.temp.name) / "test-key.pem"
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        client_context = ssl.create_default_context(cafile=str(cert))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        def trickle():
            try:
                raw, _ = listener.accept()
                with server_context.wrap_socket(raw, server_side=True) as stream:
                    stream.recv(8192)
                    stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                    for _ in range(100):
                        stream.sendall(b"x")
                        time.sleep(0.1)
            except OSError:
                pass
            finally:
                listener.close()
        thread = threading.Thread(target=trickle, daemon=True)
        thread.start()
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        started = time.monotonic()
        try:
            with patch("bridge.resolve_callback", return_value=addresses), patch("bridge.public_address", return_value=True), patch("bridge.CALLBACK_TIMEOUT", 0.6), patch("bridge.ssl.create_default_context", return_value=client_context):
                with self.assertRaises(OSError):
                    webhook(f"https://localhost:{port}/", b"{{}}", {"Content-Type": "application/json"})
            self.assertLess(time.monotonic() - started, 2)
        finally:
            thread.join(2)

    def test_mcp_http_lifecycle_and_producer_isolation(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.bridge = self.bridge
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        root = "http://127.0.0.1:" + str(server.server_port)
        def post(path, token, value):
            req = Request(root + path, data=json.dumps(value).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json", "mcp-protocol-version": "2026-07-28", "mcp-method": value.get("method", "")})
            try:
                with urlopen(req, timeout=3) as resp:
                    return resp.status, json.load(resp)
            except HTTPError as exc:
                with exc:
                    return exc.code, json.load(exc)
        def rpc(method, params=None):
            status, result = post("/mcp", SUBSCRIBER, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}}})
            self.assertEqual(status, 200)
            return result
        try:
            self.assertIn("events", rpc("server/discover")["result"]["capabilities"])
            self.assertEqual(rpc("tools/list")["result"]["tools"], [])
            self.assertEqual(len(rpc("events/list")["result"]["events"]), 2)
            self.assertIn("id", rpc("events/subscribe", self.subscription())["result"])
            self.assertEqual(post("/publish", SUBSCRIBER, event())[0], 401)
            for invalid_id in ("evt_😀", "evt_bad\r\nInjected: value", "", "x" * 201):
                self.assertEqual(post("/publish", PRODUCER, event(invalid_id))[0], 400)
            self.assertEqual(self.bridge.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
            self.assertEqual(post("/publish", PRODUCER, event())[0], 200)
            wait_for(lambda: bool(self.receiver.calls))
            self.assertEqual(rpc("events/unsubscribe", self.subscription())["result"], {})
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_http_subprocess_restart_recovers_failed_delivery(self):
        self.bridge.close()
        marker = Path(self.temp.name) / "accept"
        received = Path(self.temp.name) / "received"
        script = Path(__file__).with_name("http_process.py")
        processes = []
        def start():
            process = subprocess.Popen([sys.executable, str(script), self.db, self.cfg, str(marker), str(received)], stdout=subprocess.PIPE, text=True)
            processes.append(process)
            return process, "http://127.0.0.1:" + process.stdout.readline().strip()
        def post(root, path, token, data):
            req = Request(root + path, data=json.dumps(data).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            with urlopen(req, timeout=3) as response:
                return json.load(response)
        try:
            first, root = start()
            result = post(root, "/mcp", SUBSCRIBER, {"jsonrpc": "2.0", "id": 1, "method": "events/subscribe", "params": self.subscription()})
            self.assertIn("id", result["result"])
            post(root, "/publish", PRODUCER, event())
            def attempted():
                from contextlib import closing
                import sqlite3
                with closing(sqlite3.connect(self.db)) as db:
                    row = db.execute("SELECT attempts FROM deliveries").fetchone()
                    return row and row[0] >= 1
            wait_for(attempted)
            first.terminate()
            first.wait(timeout=5)
            marker.touch()
            second, root = start()
            wait_for(lambda: received.exists() and bool(received.read_text(encoding="utf-8")), timeout=5)
            self.assertEqual(received.read_text(encoding="utf-8").splitlines(), ["evt_test_001"])
            unsub = post(root, "/mcp", SUBSCRIBER, {"jsonrpc": "2.0", "id": 2, "method": "events/unsubscribe", "params": self.subscription()})
            self.assertEqual(unsub["result"], {})
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)
                process.stdout.close()
            self.bridge = Bridge(self.db, self.cfg, transport=self.receiver, workers=0)


if __name__ == "__main__":
    unittest.main()
