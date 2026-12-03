# Signed Webhook Delivery

**Question:** What does an HMAC signature protect in a webhook receiver, and what does it leave open? This local Python receiver signs the raw body with HMAC-SHA256, verifies the signature before JSON parsing, and uses SQLite to make authenticated event handling idempotent across concurrent requests and server restarts.

## 30-second evidence check

```bash
python3 -m unittest discover -s tests -v
```

On this Mac, the suite reported `Ran 19 tests` and `OK` on December 3, 2026. The HTTP tests use a temporary server on `127.0.0.1`; no external service or real secret is needed.

## Case study: a valid request sent twice

**Hypothesis:** A valid signature authenticates the bytes, but does not prove that the delivery is new. The receiver has no replay state.

**Experiment:** `test_exact_request_replay_is_currently_accepted` sends the same JSON body and `X-Hub-Signature-256` value twice to the local HTTP server.

**Baseline:** Before deduplication, the two HTTP status codes were `200, 200`, and both responses said `accepted`. This differed from an initial `200/409` prediction because signature verification had no memory.

**Current behavior:** The first authenticated event ID is inserted into SQLite and returns `200 accepted`. An identical retry returns `200 duplicate`, allowing a legitimate sender to stop retrying without repeating downstream work. Reusing the same ID with different signed content returns `409 event id conflict`.

**Concurrency evidence:** Eight identical deliveries are released at the same time. SQLite's primary-key constraint and atomic `INSERT OR IGNORE` produce one `accepted` result and seven `duplicate` results. A restart test opens a new HTTP server against the same database and still recognizes the duplicate.

Returning `200` for an identical duplicate is deliberate: duplication is expected in at-least-once delivery. A conflict is reserved for an authenticated event ID reused with different content.

## Independent cryptographic check

The signature test also checks [RFC 4231, test case 1](https://www.rfc-editor.org/rfc/rfc4231#section-4.2): a 20-byte `0b` key and `Hi There` body must produce HMAC-SHA256 `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`. This checks the signer against a published value, beyond signing and verifying with the same implementation.

## Run locally

```bash
WEBHOOK_SECRET=local-demo-only python3 webhook_receiver.py --database webhook-events.sqlite3
```

The receiver listens on `127.0.0.1:8080` at `POST /webhook`. Send the HMAC-SHA256 signature of the raw request body in `X-Hub-Signature-256` as `sha256=<64 lowercase hex characters>`. The signed JSON object must contain a non-empty string `id` no longer than 128 characters. Missing or invalid signatures receive `401`; malformed input receives `400`; bodies over 64 KiB receive `413`.

## Design decisions

The body remains bytes until signature verification. Parsing and serializing JSON can change whitespace or field order and therefore change the signed bytes. The final comparison uses `hmac.compare_digest`. The event ID is read only after verification, so it is part of the authenticated body. SQLite stores both the ID and a SHA-256 digest of the body to distinguish an identical retry from conflicting content.

## Current limits

This is a local receiver prototype. Deduplication prevents repeated acceptance of a retained event ID, but there is no authenticated timestamp, expiry policy, event dispatch, sender retry worker, or production deployment. The SQLite database is a single-node design and has no cleanup policy yet. It binds to loopback by default; any deployment beyond that requires HTTPS and further hardening. Test and demo secrets are dummy values. Never commit a real signing secret.
