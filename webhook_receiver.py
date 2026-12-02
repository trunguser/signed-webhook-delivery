"""Minimal HTTP receiver for signed webhook deliveries."""

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from webhook_signature import verify_signature

MAX_BODY_BYTES = 64 * 1024


def make_handler(secret: bytes):
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("secret must be non-empty bytes")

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
            if not verify_signature(secret, body, self.headers.get("X-Hub-Signature-256")):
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

            # Acknowledgement only. No event is stored or dispatched yet.
            self._reply(200, b"accepted")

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
    parser = argparse.ArgumentParser(description="Local signed webhook receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    secret = os.environ.get("WEBHOOK_SECRET")
    if not secret:
        parser.error("set WEBHOOK_SECRET to a non-empty value")

    server = ThreadingHTTPServer((args.host, args.port), make_handler(secret.encode()))
    print(f"Listening on http://{args.host}:{args.port}/webhook", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
