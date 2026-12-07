import hashlib
import hmac
import os
import time
import urllib.error
import urllib.request


BASE_URL = os.environ.get("WEBHOOK_SMOKE_URL", "http://127.0.0.1:18080")
SECRET = os.environ["WEBHOOK_SMOKE_SECRET"].encode()


def request(path, *, body=None, headers=None):
    method = "POST" if body is not None else "GET"
    value = urllib.request.Request(
        BASE_URL + path,
        data=body,
        headers=headers or {},
        method=method,
    )
    with urllib.request.urlopen(value, timeout=2) as response:
        return response.status, response.read()


def wait_until_ready():
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if request("/readyz") == (200, b"ready"):
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.25)
    raise RuntimeError("container did not become ready within 30 seconds")


def main():
    wait_until_ready()
    if request("/healthz") != (200, b"ok"):
        raise RuntimeError("liveness check failed")
    body = b'{"id":"container-smoke-event","event":"build.completed"}'
    timestamp = int(time.time())
    headers = {
        "Content-Type": "application/json",
        "X-Webhook-Timestamp": str(timestamp),
        "X-Hub-Signature-256": "sha256="
        + hmac.new(
            SECRET,
            str(timestamp).encode("ascii") + b"." + body,
            hashlib.sha256,
        ).hexdigest(),
    }
    if request("/webhook", body=body, headers=headers) != (200, b"accepted"):
        raise RuntimeError("first signed delivery was not accepted")
    if request("/webhook", body=body, headers=headers) != (200, b"duplicate"):
        raise RuntimeError("replayed signed delivery was not deduplicated")
    print("container smoke test passed: ready, accepted, duplicate")


if __name__ == "__main__":
    main()
