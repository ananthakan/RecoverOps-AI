"""Small live checkout service with a real bounded connection pool, for the demo.

Run: python demo/checkout_service.py            healthy, pool shrinks from 60 to 6 after 20 s
     python demo/checkout_service.py --healthy  never breaks
Telemetry: GET http://127.0.0.1:8765/telemetry
"""

from __future__ import annotations

import argparse
import json
import random
import threading
import time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "checkout-service"
lock = threading.Lock()
logs: deque = deque(maxlen=40)
results: deque = deque(maxlen=200)  # (ok, latency_ms, pool_busy_pct)
configs: list = []
pool = {"size": 60, "busy": 0}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def request_once() -> None:
    start = time.monotonic()
    ok = False
    while time.monotonic() - start < 0.5:
        with lock:
            if pool["busy"] < pool["size"]:
                pool["busy"] += 1
                ok = True
                break
        time.sleep(0.01)
    if ok:
        busy_pct = 100 * pool["busy"] / pool["size"]
        time.sleep(random.uniform(0.15, 0.25))
        with lock:
            pool["busy"] -= 1
    else:
        busy_pct = 100.0
    latency = (time.monotonic() - start) * 1000
    with lock:
        results.append((ok, latency, min(busy_pct, 100.0)))
        if not ok:
            logs.append({"timestamp": now(), "service": SERVICE, "level": "ERROR",
                         "message": f"Database connection pool exhausted: timeout acquiring connection; size={pool['size']}"})


def traffic() -> None:
    while True:
        threading.Thread(target=request_once, daemon=True).start()
        time.sleep(0.01)


def shrink_pool() -> None:
    with lock:
        pool["size"] = 6
        configs.append({"config_id": "CFG-LIVE-1", "timestamp": now(), "service": SERVICE,
                        "changes": [{"key": "db_pool_max_connections", "old_value": "60", "new_value": "6"}]})


def snapshot() -> dict:
    with lock:
        recent = list(results)
        total = len(recent) or 1
        latencies = sorted(r[1] for r in recent) or [0.0]
        values = [
            ("error_rate", sum(not r[0] for r in recent) / total, "ratio", 0.0),
            ("latency_p95_ms", latencies[int(0.95 * (len(latencies) - 1))], "ms", 250.0),
            ("db_conn_pool_utilization_pct", sum(r[2] for r in recent) / total, "%", 35.0),
        ]
        return {
            "incident_id": "INC-LIVE-001",
            "title": "Live checkout-service snapshot",
            "description": "Read-only snapshot of the demo checkout service.",
            "reported_at": now(),
            "affected_services": [SERVICE],
            "logs": list(logs),
            "metrics": [{"timestamp": now(), "service": SERVICE, "name": n, "value": round(v, 3),
                         "unit": u, "baseline": b} for n, v, u, b in values],
            "configs": list(configs),
        }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path != "/telemetry":
            self.send_error(404)
            return
        body = json.dumps(snapshot()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--healthy", action="store_true")
    parser.add_argument("--fault-after", type=float, default=20)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    threading.Thread(target=traffic, daemon=True).start()
    if not args.healthy:
        threading.Timer(args.fault_after, shrink_pool).start()
    print(f"Serving telemetry on http://127.0.0.1:{args.port}/telemetry")
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
