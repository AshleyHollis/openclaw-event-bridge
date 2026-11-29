"""Run actual HTTP/SQLite bridge in a subprocess with a synthetic callback transport."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bridge import Bridge, Handler, ThreadingHTTPServer

control = Path(sys.argv[3])
received = Path(sys.argv[4])


def transport(url, body, headers):
    message = json.loads(body)
    if message.get("type") == "verification":
        return 200, json.dumps({"challenge": message["challenge"]}).encode()
    if not control.exists():
        return 503, b""
    with received.open("a", encoding="utf-8") as file:
        file.write(message["eventId"] + "\n")
    return 200, b""


bridge = Bridge(sys.argv[1], sys.argv[2], transport=transport)
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.bridge = bridge
print(server.server_port, flush=True)
try:
    server.serve_forever()
finally:
    server.server_close()
    bridge.close()
