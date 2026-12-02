# Signed Webhook Delivery

**Question:** What does an HMAC signature protect in a webhook receiver, and what does it leave open? This local Python receiver signs the raw body with HMAC-SHA256, verifies the signature before JSON parsing, and uses real HTTP requests in its tests. Its first investigation shows that a valid signed request can be sent twice and accepted twice.

## 30-second evidence check

```bash
python3 -m unittest discover -s tests -v
```

On this Mac, the suite reported `Ran 15 tests` and `OK` on December 2, 2026. The HTTP tests use a temporary server on `127.0.0.1`; no external service or real secret is needed.

## Case study: a valid request sent twice

**Hypothesis:** A valid signature authenticates the bytes, but does not prove that the delivery is new. The receiver has no replay state.

**Experiment:** `test_exact_request_replay_is_currently_accepted` sends the same JSON body and `X-Hub-Signature-256` value twice to the local HTTP server.

**Observed:** The two HTTP status codes were `200, 200`. This differs from an initial `200/409` prediction. The current code neither checks a signed timestamp nor records an event ID, so both requests pass the same checks. The test demonstrates repeated *acceptance*, not duplicate downstream effects: this prototype has no event processing yet.

**Next design question:** How should a receiver distinguish a legitimate retry from an attacker replay, and how long should it retain a processed event ID? That choice needs to account for the sender's retry window and the reliability of the storage used for deduplication.

## Independent cryptographic check

The signature test also checks [RFC 4231, test case 1](https://www.rfc-editor.org/rfc/rfc4231#section-4.2): a 20-byte `0b` key and `Hi There` body must produce HMAC-SHA256 `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`. This checks the signer against a published value, beyond signing and verifying with the same implementation.

## Run locally

```bash
WEBHOOK_SECRET=local-demo-only python3 webhook_receiver.py
```

The receiver listens on `127.0.0.1:8080` at `POST /webhook`. Send the HMAC-SHA256 signature of the raw request body in `X-Hub-Signature-256` as `sha256=<64 lowercase hex characters>`. A valid signed JSON object receives `200`. Missing or invalid signatures receive `401`; malformed JSON receives `400`; bodies over 64 KiB receive `413`.

## Design decisions

The body must remain bytes until signature verification. Parsing and serializing JSON can change whitespace or field order and therefore change the signed bytes. The final comparison uses `hmac.compare_digest`. Changing `evt-1` to `evt-2` changes the raw body, so the original signature no longer matches.

## Current limits

This is a local receiver prototype. A valid request can still be replayed. The receiver does not store or dispatch events, retry delivery, or run as a production service. It binds to loopback by default; any deployment beyond that requires HTTPS and further hardening. Test and demo secrets are dummy values. Never commit a real signing secret.
