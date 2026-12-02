# Signed Webhook Delivery

A security-focused learning project built in small, testable steps. Day 1 implements HMAC-SHA256 signatures over the exact raw body. Day 2 adds a local HTTP receiver that verifies the signature before parsing JSON.

## Run tests

```bash
python3 -m unittest discover -s tests -v
```

All 13 tests passed on macOS on December 2, 2026. Six tests make real HTTP requests to a temporary server on `127.0.0.1`.

## Run locally

```bash
WEBHOOK_SECRET=local-demo-only python3 webhook_receiver.py
```

The receiver listens on `127.0.0.1:8080` at `POST /webhook`. Send the HMAC-SHA256 signature of the raw request body in `X-Hub-Signature-256` as `sha256=<64 lowercase hex characters>`. A valid signed JSON object receives `200`. Missing or invalid signatures receive `401`; malformed JSON receives `400`; bodies over 64 KiB receive `413`.

## Security reasoning

The body must remain bytes until signature verification. Parsing and serializing JSON can change whitespace or field order and therefore change the signed bytes. The final comparison uses `hmac.compare_digest`. Changing `evt-1` to `evt-2` changes the raw body, so the original signature no longer matches.

## Current limits

This is a local receiver prototype. A valid request can still be replayed. The receiver does not store or dispatch events, retry delivery, or run as a production service. It binds to loopback by default; any deployment beyond that requires HTTPS and further hardening. Test and demo secrets are dummy values. Never commit a real signing secret.
