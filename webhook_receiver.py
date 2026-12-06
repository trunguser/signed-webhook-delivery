"""Minimal HTTP receiver for timestamped signed webhook deliveries."""
import argparse
import json
import os
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from event_store import EventStore
from webhook_signature import verify_request

MAX_BODY_BYTES = 64 * 1024
DEFAULT_TIMESTAMP_TOLERANCE_SECONDS = 300

def make_handler(secret: bytes, database_path: str, *, clock=time.time, timestamp_tolerance_seconds: int = DEFAULT_TIMESTAMP_TOLERANCE_SECONDS):
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("secret must be non-empty bytes")
    if isinstance(timestamp_tolerance_seconds, bool) or not isinstance(timestamp_tolerance_seconds, int) or timestamp_tolerance_seconds < 0:
        raise ValueError("timestamp tolerance must be a non-negative integer")
    store = EventStore(database_path)

    class WebhookHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/webhook":
                self.send_error(404)
                return
            length = self.headers.get("Content-Length")
            try:
                size = int(length) if length is not None else -1
            except ValueError:
                size = -1
            if size < 0:
                self._reply(400, b"invalid request")
                return
            if size > MAX_BODY_BYTES:
                self._reply(413, b"payload too large")
                return
            body = self.rfile.read(size)
            if len(body) != size:
                self._reply(400, b"invalid request")
                return
            timestamp = self.headers.get("X-Webhook-Timestamp")
            signature = self.headers.get("X-Hub-Signature-256")
            if not verify_request(secret, body, signature, timestamp, now=int(clock()), tolerance_seconds=timestamp_tolerance_seconds):
                self._reply(401, b"unauthorized")
                return
            try:
                event = json.loads(body)
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._reply(400, b"invalid JSON")
                return
            if not isinstance(event, dict):
                self._reply(400, b"invalid JSON")
                return
            event_id = event.get("id")
            if not isinstance(event_id, str) or not event_id or len(event_id) > 128:
                self._reply(400, b"invalid event id")
                return
            try:
                result = store.record(event_id, body)
            except sqlite3.Error:
                self._reply(503, b"storage unavailable")
                return
            if result == "conflict":
                self._reply(409, b"event id conflict")
                return
            self._reply(200, b"accepted" if result == "new" else b"duplicate")

        def do_GET(self):
            self._reply(405, b"method not allowed")

        def _reply(self, status: int, message: bytes):
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            self.wfile.write(message)

    return WebhookHandler

def main():
    parser = argparse.ArgumentParser(description="Local timestamped webhook receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--database", default="webhook-events.sqlite3")
    parser.add_argument("--timestamp-tolerance", type=int, default=DEFAULT_TIMESTAMP_TOLERANCE_SECONDS)
    args = parser.parse_args()
    secret = os.environ.get("WEBHOOK_SECRET")
    if not secret:
        parser.error("set WEBHOOK_SECRET to a non-empty value")
    if args.timestamp_tolerance < 0:
        parser.error("--timestamp-tolerance must be non-negative")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(secret.encode(), args.database, timestamp_tolerance_seconds=args.timestamp_tolerance))
    print(f"Listening on http://{args.host}:{args.port}/webhook", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
