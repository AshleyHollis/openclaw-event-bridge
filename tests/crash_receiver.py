"""Simulate a receiver accepting an event immediately before publisher process death."""
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bridge import Bridge


def transport(url, body, headers):
    event = json.loads(body)
    Path(sys.argv[3]).write_text(json.dumps([event["eventId"]]), encoding="utf-8")
    os._exit(17)


bridge = Bridge(sys.argv[1], sys.argv[2], transport=transport)
time.sleep(10)
bridge.close()
