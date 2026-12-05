# Signed Webhook Delivery

> A security-focused Python webhook receiver that authenticates the exact HTTP request body and handles duplicate delivery atomically.

[![Python 3](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/runtime-stdlib%20only-4A5568?style=flat-square)](#run-locally)

This repository studies a specific security boundary: an HMAC signature can authenticate webhook bytes, but it does not prove that a valid delivery is new. The receiver therefore combines raw-body HMAC-SHA256 verification with durable, atomic event deduplication in SQLite.

## Security properties

| Property | Mechanism | Result |
| --- | --- | --- |
| Request authenticity | HMAC-SHA256 over the raw body | Modified bodies and incorrect secrets are rejected |
| Timing-safe comparison | `hmac.compare_digest` | Signature comparison avoids ordinary equality checks |
| Idempotent delivery | Authenticated event ID plus body digest | Exact retries are acknowledged as duplicates while their ID is retained |
| Conflict detection | Same event ID, different signed body | Receiver returns `409 Conflict` |
| Durable replay state | SQLite primary key | Duplicates remain detectable after restart |
| Concurrent safety | Atomic `INSERT OR IGNORE` | The eight-request test observes one acceptance and seven duplicate responses |

## Request flow

```mermaid
flowchart LR
    A[Raw HTTP body] --> B[Validate signature format]
    B --> C[Compute HMAC-SHA256]
    C --> D{Constant-time match?}
    D -- No --> E[401 Unauthorized]
    D -- Yes --> F[Parse authenticated JSON]
    F --> G[Read event ID]
    G --> H{Atomic SQLite insert}
    H -- New ID --> I[200 accepted]
    H -- Same ID and body --> J[200 duplicate]
    H -- Same ID, different body --> K[409 event id conflict]
```

The body remains bytes until verification succeeds. Parsing JSON first could change whitespace, encoding, or field order and would no longer verify the exact bytes signed by the sender.

## HTTP contract

Send a JSON object to `POST /webhook`. The object must contain a non-empty string `id` of at most 128 characters.

```http
POST /webhook HTTP/1.1
Host: 127.0.0.1:8080
Content-Type: application/json
X-Hub-Signature-256: sha256=<64 lowercase hexadecimal characters>

{"event":"build.completed","id":"evt-1"}
```

| Status | Response | Meaning |
| ---: | --- | --- |
| `200` | `accepted` | First authenticated delivery for the event ID |
| `200` | `duplicate` | Identical authenticated retry; no second acceptance |
| `400` | `invalid request` / `invalid JSON` / `invalid event id` | Invalid length, malformed authenticated JSON, or invalid event ID |
| `401` | `unauthorized` | Signature is absent, malformed, or incorrect |
| `404` | HTML error page | POST path is not `/webhook` |
| `405` | `method not allowed` | GET request |
| `409` | `event id conflict` | Event ID was previously used with different content |
| `413` | `payload too large` | Body exceeds 64 KiB |

Returning `200` for an identical duplicate is deliberate. Webhook systems commonly use at-least-once delivery, so a successful duplicate response lets a legitimate sender stop retrying without a second acceptance. This receiver does not dispatch events.

## Run locally

Use Python 3.10 or newer. The receiver uses only the Python standard library.

```bash
export WEBHOOK_SECRET='local-demo-only'
python3 webhook_receiver.py --database webhook-events.sqlite3
```

It listens on `127.0.0.1:8080` by default. `local-demo-only` is demonstration data, not a production secret.

## Verification

Run the complete suite:

```bash
python3 -m unittest discover -s tests -v
```

Verified on macOS on December 3, 2026:

```text
Ran 19 tests in 1.125s

OK
```

The suite covers signature validation, modified bodies, wrong secrets, malformed input, the RFC 4231 test vector, HTTP behavior, payload limits, restart persistence, event-ID conflicts, and an eight-request concurrency race.

### Independent cryptographic vector

The implementation is checked against [RFC 4231 test case 1](https://www.rfc-editor.org/rfc/rfc4231#section-4.2), not only against its own verifier. A 20-byte `0b` key and the body `Hi There` must produce:

```text
b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
```

### Concurrency experiment

Eight identical, valid deliveries are released simultaneously. SQLite's primary-key constraint and atomic insert produce exactly one `accepted` result and seven `duplicate` results. A separate restart test opens a new receiver against the same database and confirms that the retained event remains a duplicate.

## Repository layout

```text
signed-webhook-delivery/
├── event_store.py                  SQLite-backed atomic deduplication
├── webhook_receiver.py             Local HTTP receiver and request policy
├── webhook_signature.py            HMAC signing and verification primitives
└── tests/
    ├── test_webhook_receiver.py    HTTP, persistence, conflict, and race tests
    └── test_webhook_signature.py   Cryptographic and input-validation tests
```

## Threat model and limits

The receiver rejects modified bodies without a valid signature and acknowledges repeated deliveries of a retained event ID as duplicates on one SQLite-backed node.

It does **not** yet provide:

- an authenticated timestamp or delivery expiry window;
- database cleanup and retention policy;
- distributed deduplication across multiple receiver nodes;
- HTTPS termination, secret rotation, or production deployment hardening;
- event dispatch, a sender, or retry scheduling.

A captured valid request can still be replayed after its database record is removed. Any deployment beyond loopback requires TLS and a broader operational security design.

## Engineering notes

- The event ID is read only after signature verification, so it is part of the authenticated body.
- SQLite stores the event ID and a SHA-256 digest of the raw body. This distinguishes an identical retry from conflicting signed content.
- Test servers bind to `127.0.0.1` and use temporary databases. Tests require no external services or real credentials.
- Real webhook secrets must never be committed to source control.
