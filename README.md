# Signed Webhook Delivery

> A security-focused Python webhook receiver that authenticates the exact HTTP request body and handles duplicate delivery atomically.

[![Python 3](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/runtime-stdlib%20only-4A5568?style=flat-square)](#run-locally)

This repository studies a specific security boundary: an HMAC signature can authenticate webhook bytes, but it does not prove that a valid delivery is new. The receiver therefore combines raw-body HMAC-SHA256 verification with durable, atomic event deduplication in SQLite.

## Security properties

| Property | Mechanism | Result |
| --- | --- | --- |
| Request authenticity | HMAC-SHA256 over timestamp plus raw body | Modified bodies, timestamps, and incorrect secrets are rejected |
| Request framing | Single-value security headers and no transfer encoding | Ambiguous framing and duplicate authentication metadata are rejected before body processing |
| JSON semantics | Strict UTF-8 decoding, bounded nesting, unique object keys, and finite standard values | A signed payload has one application-visible object interpretation without encoding ambiguity or unbounded parser depth |
| Key rotation | Versioned signatures with authenticated key IDs | Old and new keys can overlap without trying every secret |
| Timing-safe comparison | `hmac.compare_digest` | Signature comparison avoids ordinary equality checks |
| Idempotent delivery | Authenticated event ID plus body digest | Exact retries are acknowledged as duplicates while their ID is retained |
| Conflict detection | Same event ID, different signed body | Receiver returns `409 Conflict` |
| Durable receipt | SQLite transaction | `200 accepted` and `200 duplicate` are sent only after the receipt transaction commits |
| Durable queue | Receipt and job share one transaction | New deliveries are not acknowledged without a recoverable queued job |
| Payload minimization | Terminal jobs replace their raw body with an empty BLOB | Retried work keeps the bytes it needs while completed work no longer exposes them through normal queries |
| Bounded retention cleanup | Terminal receipts are purged in an explicit cutoff-and-limit transaction | Active and retryable work is preserved while operators control replay-retention duration and write-lock size |
| Relational integrity | SQLite foreign-key enforcement on every connection | A processing job cannot exist without its durable receipt |
| Runtime isolation | Non-root container, read-only root filesystem, dropped capabilities, and writable data volume | The service runs with a narrower container boundary while SQLite retains durable storage |
| Container vulnerability gate | Pinned Trivy scan of the tested image | HIGH and CRITICAL findings are preserved; fixable CRITICAL findings block the pull request |
| Container inventory | CycloneDX SBOM plus image ID and source commit | The retained artifact identifies the tested image and inventories its discovered components |
| Source analysis | Commit-pinned CodeQL with Python `security-extended` queries | Pull requests, `main`, and weekly scans upload code-scanning results and retain SARIF evidence for 14 days |
| Workflow dependencies | Full-SHA policy test plus weekly grouped Dependabot checks | Mutable external Action references fail CI; CodeQL steps update atomically and proposed updates still require PR review |
| Durable delivery | SQLite outbox and attempt history | Sender retries survive process restarts and remain auditable |
| Schema compatibility | Per-component version and structural contract | Startup fails before serving when required tables, columns, types, primary-key collations, or versions are incompatible |
| Destination scope | Explicit scheme, host, and port allowlist | The production transport denies destinations outside operator-approved origins |
| Concurrent safety | Atomic `INSERT OR IGNORE` | The eight-request test observes one acceptance and seven duplicate responses |

## Request flow

```mermaid
flowchart LR
    A[HTTP request] --> B[Reject ambiguous headers]
    B --> C[Read bounded raw body]
    C --> D[Validate timestamp window]
    D --> E[HMAC timestamp + body]
    E --> F{Constant-time match?}
    F -- No --> G[401 Unauthorized]
    F -- Yes --> H[Parse strict JSON]
    H --> I[Reject duplicate keys and constants]
    I --> J[Read event ID]
    J --> K{Atomic SQLite insert}
    K -- New ID --> L[Create queued job]
    L --> M[200 accepted]
    K -- Same ID and body --> N[200 duplicate]
    K -- Same ID, different body --> O[409 event id conflict]
```

In keyring mode, the signature is computed over the protocol version, key ID,
ASCII Unix timestamp, and exact raw body:

```text
HMAC-SHA256(secret, "v1" + "." + key_id + "." + timestamp + "." + raw_body)
```

The receiver authenticates the version and key ID rather than treating them as
trusted routing metadata. It requires `X-Webhook-Version`,
`X-Webhook-Key-Id`, and `X-Webhook-Timestamp`, and rejects requests more than
300 seconds away from its clock by default. Before reading the body, the
receiver requires exactly one non-empty `Host`, validates a single
`Content-Length`, rejects duplicate authentication headers and any
`Transfer-Encoding`. `Content-Encoding`
must be absent or the single value `identity`; encoded request bodies are not
decoded by this receiver and are rejected before reading or persistence. This
keeps the application from choosing one interpretation of duplicated
authentication or framing metadata while another HTTP component chooses
another. Unknown key IDs and invalid signatures share the same generic `401`
response. The body remains bytes until
verification succeeds; parsing JSON first could change whitespace, encoding,
or field order.

`Content-Length` is accepted only as one non-empty sequence of ASCII decimal
digits. Forms that Python would otherwise coerce, such as a leading plus sign
or embedded numeric separators, are rejected before any body bytes are read.
Leading zeroes remain valid HTTP decimal syntax. This narrows the framing
grammar shared with an upstream proxy without claiming protection from every
HTTP desynchronization issue outside this application process.

Clock access is an authentication dependency. A non-callable clock fails
handler construction, while an exception or invalid request-time sample
returns generic `503 service unavailable` without recording a receipt. A retry
can be accepted after the clock recovers. Boolean, negative, non-numeric, and
non-finite samples are not interpreted as Unix seconds.

The outbound worker also rejects a clock value that cannot fit the signature
protocol's 12-digit timestamp grammar before claiming a delivery lease. This
prevents an unsignable time sample from leaving queued work temporarily stranded
as `delivering`.

The declared body must arrive within one absolute ten-second window by
default. Each bounded read uses only the remaining budget, so sending one byte
at a time cannot restart the timeout. An expired body read returns generic
`408 request timeout` before authentication or receipt persistence. This
deadline limits an individual request. The receiver also caps active request
threads at 32 by default (`--max-active-requests` sets a positive limit).
When every slot is occupied, a newly accepted connection gets an empty `503`
and closes without reading or persisting a delivery. The slot returns when its
request thread exits. This is a per-process concurrency limit; an upstream
connection or request-rate limit may still be needed for larger deployments.
The receiver gives the request line and headers one absolute ten-second window
by default (`--header-read-timeout`). Every socket receive uses only the
remaining time, so a client sending one byte at a time cannot keep a slot
indefinitely. The deadline ends after header parsing; the body has its own
absolute deadline. An upstream connection limit may still be needed at scale.

## HTTP contract

Send a JSON object to `POST /webhook` with `Content-Type: application/json`.
The media type may include only a UTF-8 charset parameter. The object must contain
a non-empty string `id` of at most 128 characters using the HTTP token alphabet.
The charset may be written as `utf-8` or exactly quoted as `"utf-8"`; malformed
or unmatched quoting is rejected instead of being normalized.
After signature verification, the exact body bytes must decode as strict UTF-8.
UTF-16, UTF-32, and byte-order marks are rejected rather than auto-detected.
The receiver, durable receipt store, and outbound delivery queue apply this same
identity contract, preventing an event from being accepted upstream and then
becoming unrepresentable as an `Idempotency-Key`. Spaces, control characters,
and Unicode are rejected before persistence. Duplicate keys at any nesting level
and non-standard constants such as `NaN` or `Infinity` are rejected, even when
the exact bytes carry a valid signature. JSON objects and arrays may nest at
most 64 levels; bracket characters inside strings do not consume that budget.
Numeric literals that overflow to a non-finite float are also rejected before
the event is persisted. Escaped unpaired UTF-16 surrogates in object keys or
string values are rejected before persistence; valid surrogate pairs remain
accepted as Unicode characters.

```http
POST /webhook HTTP/1.1
Host: 127.0.0.1:8080
Content-Type: application/json
X-Webhook-Timestamp: 1735689600
X-Webhook-Version: v1
X-Webhook-Key-Id: primary-2026
X-Hub-Signature-256: sha256=<64 lowercase hexadecimal characters>

{"event":"build.completed","id":"evt-1"}
```

| Status | Response | Meaning |
| ---: | --- | --- |
| `200` | `accepted` | First authenticated delivery for the event ID |
| `200` | `duplicate` | Identical authenticated retry; no second acceptance |
| `200` | `ok` / `ready` | `GET /healthz` process liveness or `GET /readyz` verified storage readiness |
| `400` | `invalid request` / `ambiguous request` / `invalid JSON` / `invalid event id` | Invalid framing, duplicate security headers, malformed authenticated JSON, or invalid event ID |
| `401` | `unauthorized` | Signature is absent, malformed, or incorrect |
| `404` | HTML error page | POST path is not `/webhook` |
| `405` | `method not allowed` | GET request |
| `408` | `request timeout` | The complete declared body did not arrive within the read deadline |
| `409` | `event id conflict` | Event ID was previously used with different content |
| `413` | `payload too large` | Body exceeds 64 KiB |
| `415` | `unsupported media type` / `unsupported content encoding` | Missing or unsupported JSON media type, parameters, or body encoding |
| `503` | `storage unavailable` | SQLite could not open, read, write, or commit the receipt. The response is generic and does not include database details. |

`GET /healthz` reports only that the HTTP process can respond. `GET /readyz`
opens the configured SQLite database, starts a write transaction, and performs
no-op updates against the receipt and processing-job tables. It returns
`503 storage unavailable` if either table is unavailable for the receiver's
durable acknowledgement path. The readiness response does not expose database
paths or SQLite error details.

Keyring mode requires the versioned signature protocol. Senders must synchronize
their clocks and sign the version, key ID, timestamp, and raw request body. The
default acceptance window is five minutes and can be changed with
`--timestamp-tolerance`.

For migration, setting only `WEBHOOK_SECRET` keeps the previous timestamp-plus-
body protocol. It does not support rotation. Setting `WEBHOOK_KEYS` enables the
versioned protocol and takes precedence if both variables exist. Raw-body-only
signatures are never accepted by the HTTP receiver.
An explicitly set but empty `WEBHOOK_KEYS` fails startup, even when
`WEBHOOK_SECRET` is also set; it cannot silently re-enable legacy mode.

`EventStore` and `DeliveryStore` require a file-backed SQLite database.
Both reject paths that normalize to `:memory:` at construction because each
operation opens a new connection and would lose the initialized schema.

A SQLite trigger can skip a write without raising an exception. Both stores
check affected row counts before committing a claim, a receipt with its job,
a delivery result with its history, or a retention batch. A skipped required
write rolls back the transaction. If recording an outbound result fails
after transport, lease recovery may repeat that delivery.

The receiver sends `200 accepted` or `200 duplicate` only after the SQLite transaction exits successfully. If a database operation or commit fails, the request receives `503 storage unavailable`; it is not treated as a duplicate. A sender can retry after storage recovers. A failed transaction does not create a receipt, so a successful retry can be accepted normally.

Both receipt and outbound stores require an ignored insert to resolve to the
same event ID. If another SQLite constraint suppresses the insert, the receipt
path returns sanitized `503 storage unavailable` and outbound enqueue raises a
database error instead of misclassifying the attempt as a conflict.

A duplicate acknowledgement also requires the receipt's processing job to still
exist. If external corruption or manual database changes remove that job while
leaving its receipt, the receiver fails closed with `503 storage unavailable`
instead of claiming that the event remains durably queued.

`accepted` and `duplicate` acknowledge durable ingestion only; they do not claim
that downstream work succeeded. A new receipt and its queued processing job are
committed atomically. `WebhookWorker` claims one job, invokes an injected
application handler, and persists completion, bounded retry, or terminal
failure. A deployment-specific service loop and business handler remain outside
the core.

The worker treats claimed SQLite content as untrusted. Before invoking the
application handler, it revalidates the event identity, byte body, and positive
integer claim generation. Invalid stored data is terminalized as
`InvalidStoredJob`, its body is discarded, and no application side effect is
attempted.

## Container runtime

Build the receiver image:

```bash
docker build --tag signed-webhook-delivery:local .
```

Run it with a disposable development secret and a dedicated SQLite volume:

```bash
docker volume create webhook-data
docker run --rm \
  --name webhook-runtime \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --mount source=webhook-data,target=/data \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 128 \
  --env WEBHOOK_SECRET=replace-for-local-testing \
  --publish 127.0.0.1:8080:8080 \
  signed-webhook-delivery:local
```

The image runs as UID and GID `10001`. Application files and the container root
filesystem are read-only; only the named `/data` volume stores SQLite state.
The built-in health check calls `/readyz`, so it verifies database read/write
access rather than process liveness alone. The CI smoke test builds the image,
verifies these runtime restrictions, sends one valid signed delivery, and
confirms that the same delivery is returned as `duplicate`.

The workflow records the local image ID, image tag, and full source commit, then
generates a CycloneDX SBOM for that same tag. A repository-owned validator rejects
a mismatched image identity (including Trivy's SBOM image ID), missing tag,
malformed or mismatched source commit against the image revision label, invalid
SBOM format, or empty component inventory.
The inspect record, subject record, and SBOM are retained together as the
`container-supply-chain-evidence` artifact for 14 days. This establishes
traceability inside one workflow run; it is not a
registry signature or a provenance attestation.

The container workflow also scans the exact image used by the smoke test with a
commit-pinned Trivy Action. It preserves HIGH and CRITICAL findings as a SARIF
artifact for 14 days and fails when a CRITICAL vulnerability has an available
fix. Unfixed findings remain visible in the report but do not create an
unresolvable merge gate. A passing scan is evidence about the scanner database,
image contents, and policy at that run time; it is not a claim that the service
has no vulnerabilities.

The example secret is not suitable for deployment. Runtime secret injection,
TLS termination, image registry policy, ongoing vulnerability monitoring and
remediation, and orchestration remain deployment responsibilities.

## Processing state model

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> processing: claim lease
    processing --> succeeded: complete
    processing --> queued: scheduled retry
    processing --> failed: terminal failure
    processing --> processing: recover expired lease
```

Opening a store creates missing claim indexes. On a large existing database
allow time and disk space for the initial index builds, which can block
writers. The partial indexes cover queued outbound schedules and active
leases. They do not bound the cost of sorting a large set of eligible jobs.
No version bump is needed. Older binaries can leave these indexes in place
when they support the same table versions.

Both queues give due retries and expired leases priority over first attempts.
They order recovery by retry time or lease expiry, breaking ties by event ID.
This keeps a continuous stream of new work from blocking recovery. A sustained
backlog of due recoveries can delay first attempts. Neither queue guarantees
FIFO or bounded wait under overload.

Only one SQLite transaction can claim a job at a time. `attempt_count` increases
on each claim, including recovery after a worker crash. The counter starts
over when a purged ID is accepted again. Each processing claim also gets a
fresh 128-bit random token in the same transaction. Pass the returned
`ProcessingJob` to `complete` or `fail`. Completion, retry, and failure must
match both the attempt and the token, even for identical replayed bodies.
Once another worker recovers a job, the expired claim cannot change it.
The outbound delivery store checks its attempt generation and records an
attempt only after verifying ownership inside the transaction. If the next outbound attempt number
already exists in audit history, the store terminalizes the delivery as
`InvalidAttemptHistory` before transport instead of risking an unrecorded or
repeated send. Both stores reject a lease whose clock
or deadline cannot fit SQLite's signed 64-bit integer range before opening the
claim transaction.

Queued and retryable jobs retain their raw body because the worker still needs
it. A successful or terminally failed transition replaces that body with an
empty BLOB while preserving the receipt digest used for replay detection. This
is logical data minimization, not forensic erasure: previous bytes may remain in
SQLite pages, the write-ahead log, filesystem snapshots, or backups.

`EventStore.purge_terminal(before=..., limit=...)` removes only successful or
terminally failed jobs whose receipt predates the supplied Unix-second cutoff.
The bounded transaction does not delete queued or processing work. Purging also
removes the replay receipt, so the same event ID can be accepted as new later.
Cutoffs outside SQLite's supported Unix-second datetime range are rejected
instead of being converted to `NULL` and silently producing an empty batch.
The cutoff must not include a receipt whose signed request could still pass
timestamp validation. Operators must choose it under an explicit retention
policy.

The maintenance CLI derives that cutoff from a retention duration and refuses a
duration shorter than twice the receiver's timestamp tolerance. A request may
arrive with a timestamp up to one tolerance window in the future and remain
valid for another tolerance window. For a receiver using the default 300-second
tolerance, the minimum safe receipt duration is therefore 600 seconds.

```bash
python3 retention_policy.py \
  --database webhook-events.sqlite3 \
  --retention-seconds 604800 \
  --timestamp-tolerance 300 \
  --limit 100
```

The command refuses a missing path or an existing file without the receipt and
processing tables instead of initializing a new database. Its JSON result
contains only the cutoff, batch limit, and deleted-row count; it does not expose
event IDs or the database path. Scheduling and backup retention remain operator
responsibilities.

Job and receipt deletion share one transaction. A fault-injection test aborts
the receipt deletion after the job deletion has executed and verifies that both
rows remain, replay detection still returns `duplicate`, and the CLI exposes
only `retention cleanup failed` rather than SQLite details, event IDs, or the
database path.

The container workflow invokes the CLI against the same writable volume used by
the restricted receiver. It verifies that a 599-second policy is rejected for a
300-second timestamp tolerance, the 600-second boundary is accepted, and the
queued smoke-test receipt remains present after cleanup.

These mechanics provide durable at-least-once infrastructure; they do not claim
exactly-once business effects. A handler can still produce an external side
effect before losing its lease, so downstream operations need their own
idempotency boundary.

### Opt-in review after a worker crash

By default an expired lease is reclaimed even after `max_attempts`. That
budget limits scheduled retries after known failures. A crash before a side
effect and a crash after it can leave identical local state. Automatic
recovery favors at-least-once processing and can repeat an external effect.

For operations that need human reconciliation, construct the worker's
`EventStore` or `DeliveryStore` with `review_on_expiry=True`. This applies
to future claims made by that instance. The claim transaction persists
`ReviewOnExpiry` in `last_error`. On the next eligible poll after expiry,
even a default worker running this release holds that attempt instead of
dispatching it. The poll returns `RunResult.REVIEW_REQUIRED` (direct
`claim_next` raises `sqlite_schema.ReviewRequired` after commit). Keep polling
for other work. Held rows stay processing or delivering with a NULL lease
and `OutcomeUnknown`. They retain the body and cannot be purged as terminal.

Read `store.pending_reviews()` from the affected database. Page by passing
`after=page[-1].event_id` for the next 100 items. Rescan from the beginning
periodically. A worker can die after parking a claim but before reporting it.
Use the returned object with the same database. First ensure the prior
worker has stopped and independently check the downstream result.

- If confirmed, call `store.resolve_review(item, decision="confirm")`.
  This records success with `ConfirmedExternally`, clears processing payloads
  and does not invent a delivery response or attempt history.
- If safe to repeat, use `decision="retry"`. The next claim increments the
  existing count and keeps expiry review enabled for that retry.
- If uncertain, leave the item held. A false return means the decision
  did not apply. Refresh the list before deciding again.

This is a local store API. It cannot cancel in-flight work or verify a
remote effect. Keep an external record of operator decisions. Upgrade all
workers before enabling review. Older binaries ignore the marker. Drain
flagged claims and resolve holds before rollback. No table versions change.

## Worker retry policy

`WebhookWorker.run_once()` returns an explicit result for idle, successful,
retry-scheduled, held for review, and terminally failed executions. Retries use capped
exponential backoff with symmetric jitter. The attempt budget is checked before
another retry is scheduled, preventing poison messages from cycling forever.

Handlers must finish synchronously. The worker rejects coroutine functions
at construction. If a wrapper returns an awaitable after a claim, the worker
closes native coroutines and handles the result as a `TypeError` under the
usual retry budget. It does not run an event loop or cancel scheduled tasks.

The processing clock is validated before a job is claimed. A non-callable
clock fails worker construction, while boolean, negative, non-numeric, and
non-finite samples fail the run without changing queue state. This keeps an
invalid scheduling dependency from creating a lease that cannot be reasoned
about or recovered using the same time domain.

Failed processing attempts take a second clock sample after the handler
returns. Retry backoff starts from that completion time rather than from the
original claim, so handler runtime cannot consume the delay and trigger an
immediate retry. A backward adjustment is clamped to the claim time. If the
completion sample is invalid, the job is moved to terminal failure with the
bounded code `InvalidClockValue` instead of remaining leased.

The final jittered delay is bounded from one second through
`max_delay_seconds`. Applying those bounds after jitter prevents a zero-delay
hot retry loop and ensures positive jitter cannot exceed the operator's stated
maximum backoff.

The exponential calculation stops once the configured cap is reached, so a
large attempt generation cannot require a correspondingly large power of two.

The resulting retry timestamp must also fit SQLite's signed 64-bit integer
range. The exact maximum remains schedulable; a delay that would cross it is
converted to terminal `RetrySchedulingError` before persistence so the job does
not remain stuck under its processing lease.

Handler exception messages are not persisted because they can contain payloads,
tokens, or upstream details. Only the exception class name is stored as a
bounded diagnostic code. Storage transition failures are raised to the caller
instead of being mistaken for successful processing.

Retry jitter is evaluated only after a failed attempt needs rescheduling. If
the injected random source raises or returns a value outside its contract, the
claimed job is moved to terminal failure with `RetrySchedulingError` instead
of remaining leased. The outbound worker applies the same boundary and keeps
the triggering HTTP status when one exists.

The outbound retry timestamp must fit SQLite's signed 64-bit integer range.
An overflowing schedule becomes terminal `RetrySchedulingError` with its
attempt history recorded instead of leaving the delivery leased.

## Outbound delivery

`DeliveryStore` persists the destination, exact body, key ID, state, attempt
count, schedule, and bounded attempt history. `DeliveryWorker` signs every
attempt with a fresh timestamp and the configured v1 key, then sends the event
with an `Idempotency-Key` matching the event ID.

The queue validates its persistence contract before opening a transaction:
event IDs are 1-128 character HTTP token-safe ASCII values, destination URLs
are non-empty trimmed strings with parseable URL syntax, bodies are bytes no
larger than 64 KiB, and key IDs satisfy the v1 protocol grammar. The event-ID
grammar prevents control
characters, whitespace, or Unicode from reaching the `Idempotency-Key` header.
Rejected input creates no delivery row. Origin allowlisting, DNS/IP policy, and
HTTPS enforcement remain send-time controls because they depend on the active
transport configuration.

The worker revalidates a claimed row before signing or constructing request
headers. A malformed event ID, URL, body, or key ID is recorded as
`InvalidStoredDelivery` and closed terminally without reaching the transport.
The store validates the persisted attempt count before incrementing it; an
invalid or exhausted claim generation is terminalized without creating attempt
history or invoking the transport.
This treats legacy or externally modified SQLite content as untrusted input.
Malformed URL parser failures are normalized to the same bounded terminal path
instead of escaping after a delivery has been claimed.

Worker construction validates the complete signing keyring before any delivery
can be claimed. An empty keyring, unsafe key ID, empty secret, or non-byte
secret fails startup instead of leaving a claimed delivery leased after a
signing error. A delivery that references a valid but unavailable key ID still
fails as `UnknownKeyId` without making a network request.

The sender accepts `2xx` as success; retries `408`, `425`, `429`, `5xx`, and
network timeouts; and treats other responses as permanent. Redirects are not
followed, preventing authentication headers from crossing into another origin.
An unexpected ordinary exception from an injected transport is recorded as the
fixed retryable code `UnexpectedTransportError`. The worker finishes the claimed
attempt within its retry budget without persisting the exception message or
leaving the delivery leased.
The production transport requires HTTPS, rejects URL userinfo and fragment
delimiters even when their values are empty, uses a bounded timeout, and reads
only a bounded response prefix.
The outbound exchange timeout must be greater than zero and at most 60 seconds
for both `DeliveryWorker` and direct `HttpTransport.post` calls. Invalid values
fail before a delivery is claimed or DNS resolution begins.
`DeliveryWorker` also requires its integer lease duration to exceed the exchange
timeout; otherwise a second worker could recover the same delivery while the
first exchange is still within its configured budget. This prevents a known
configuration overlap, but synchronous DNS resolution and clock changes can
still outlast a lease. Destinations must retain their own idempotency boundary.

A transport result must be an integer HTTP status from 100 through 599. A
contract-violating result is recorded as the bounded terminal code
`InvalidTransportStatus`, without persisting the supplied value. This prevents
custom transports from misclassifying fractional or boolean values as success
or leaving a claimed delivery leased after a comparison error.

`HttpTransport` is default-deny. Its operator supplies an explicit set of
allowed origins, and every delivery must match the approved scheme, host, and
effective port exactly. Paths and queries may vary within an approved origin.
Explicit port zero and ASCII control characters are rejected before URL parsing
and origin matching, including in operator-configured origins.
HTTP requires a separate local-development opt-in as well as an allowlisted
origin. Before opening a connection, the transport resolves the approved host
and rejects the entire result if any address is loopback, private, link-local,
reserved, multicast, or otherwise non-global. Resolver failure and empty or
malformed answers also fail closed. Non-global addresses require a separate,
explicit transport opt-in for controlled local development.
Resolver results must use the address family, stream socket type, and requested
port returned by `getaddrinfo`. Malformed records fail as a sanitized terminal
destination-policy error, so a claimed delivery does not retain an active lease.

The connection is opened against the validated numeric address rather than
resolving the hostname a second time. If the first approved address is
unavailable, the transport tries the remaining approved addresses in resolver
order. For HTTPS, certificate verification and SNI retain the original hostname;
HTTP Host semantics are also based on that hostname. The transport rejects a
caller-supplied `Host` header before DNS resolution, so request routing cannot
be changed independently of the approved destination. It also owns request
body framing: callers cannot supply `Content-Length` or `Transfer-Encoding`,
and `HttpTransport.post` requires immutable `bytes` rather than letting the
HTTP library encode or stream another body type. The emitted length is derived
from those bytes. Direct HTTPS delivery
tries the next validated address when a TLS handshake fails, closes the failed
raw socket, and keeps every attempt inside the same absolute timeout budget.
Unexpected socket or TLS setup errors also close the opened raw socket before
propagating; only network errors trigger address failover.

This closes the resolver-to-connect check-to-use interval inside this process,
but it does not replace network-layer egress policy. A compromised resolver can
still return an attacker-controlled global address, and IP classification alone
cannot establish that the destination is trusted.

A timeout does not prove that the receiver rejected the request. Retries retain
the same idempotency key so a compliant receiver can safely recognize an
already-processed delivery.

The signature timestamp and lease begin immediately before the network call,
while attempt history and retry backoff use a second wall-clock sample taken
after that call finishes. A backward wall-clock adjustment is clamped to the
start time. If the completion sample is unavailable or invalid, the worker
records terminal `InvalidClockValue` from the known start time rather than
leaving the delivery leased. This prevents network time from consuming the
configured retry delay.

Resolver outages are classified as transient delivery failures: the worker
records only `DestinationResolutionError`, applies its bounded retry policy,
and does not persist resolver details. Destination-policy violations are
terminal because retrying the same disallowed origin or address set cannot make
it compliant. They are recorded only as `DestinationPolicyError`; the rejected
URL and policy message are not written to attempt history.

If SQLite schema initialization fails while the handler is being created, application startup fails rather than accepting requests without a usable receipt store. Runtime SQLite errors during request handling receive the generic `503` response above.

Each SQLite component records its own schema version in
`component_schema_versions`. On startup it checks every required table,
column declaration, nullability contract, primary key and its binary collation,
and required receipt-to-job foreign key before registering or accepting that
version. Compatible unversioned tables are adopted by layout. A partial schema,
changed primary key, missing relationship, or unsupported component version
fails closed. Runtime foreign-key enforcement
cannot restore a relationship that is absent from the schema. The receipt and
outbound components can coexist in one file without sharing a single global
version number.

Stop all old workers before deploying this change. Opening the event store
(including via the cleanup CLI) upgrades version 1 to 2 in one immediate
transaction, adding a nullable claim token. The delivery store stays at
version 1. Existing leases keep their deadlines and can be reclaimed on
expiry. Old workers lack the token check and must not run alongside the new
ones. Older receivers cannot reopen the upgraded database.

## Run locally

Use Python 3.10 or newer. The receiver uses only the Python standard library.

```bash
export WEBHOOK_SECRET='local-demo-only'
python3 webhook_receiver.py --database webhook-events.sqlite3
```

It listens on `127.0.0.1:8080` by default. `local-demo-only` is demonstration data, not a production secret.
Set `--max-active-requests` to match the instance's thread and SQLite capacity.
`--header-read-timeout` and `--body-read-timeout` accept values greater than
zero and at most 60 seconds; both default to 10.

To rotate keys, configure a JSON object with both the retiring and replacement
keys, move senders to the replacement key ID, and remove the retiring key only
after the maximum retry and clock-skew windows have elapsed:

```bash
export WEBHOOK_KEYS='{"retiring-2026":"old-demo-only","primary-2027":"new-demo-only"}'
python3 webhook_receiver.py --database webhook-events.sqlite3
```

Key IDs are 1-64 characters drawn from ASCII letters, digits, `.`, `_`, and `-`.
Environment variables are a minimal local interface, not a recommendation for
production secret distribution; production deployments should inject values
from a secret manager without writing them to source control or logs.

## Verification

Run the complete suite:

```bash
python3 -m unittest discover -s tests -v
```

The suite covers timestamp-bound and versioned signatures, authenticated key
IDs, overlapping rotation keys, stale and future timestamps, timestamp
tampering, modified bodies, wrong secrets, malformed input, the RFC 4231
raw-HMAC primitive vector, HTTP behavior, duplicate security headers,
conflicting request framing, required JSON media types, duplicate object keys,
strict ASCII-decimal content lengths,
non-standard numeric constants, shared event-identity validation, liveness and storage-backed readiness, payload
limits, absolute slow-body deadlines, active-request overload and recovery,
silent-header timeout, slow-header drips and slot recovery, restart persistence,
event-ID conflicts, concurrent delivery, storage open/insert/read/commit
failures, sanitized storage errors, retry after a failed commit,
commit-before-acknowledgement behavior, independent component schema versions,
compatible reopen, missing columns, invalid primary keys, and unsupported
versions. Queue tests cover atomic job creation,
duplicate suppression, concurrent claiming, completion, scheduled retry,
expired-lease recovery, and rejection of stale completion and failure results.
Worker tests cover idle polling, successful processing, capped exponential
backoff, deterministic jitter, error redaction, and terminal failure after the
attempt budget is exhausted.
Sender tests cover v1 headers, durable attempt history, duplicate/conflict
semantics, retryable and permanent HTTP responses, timeouts, key retirement,
attempt-budget exhaustion, stale-lease fencing, attempt-history rollback,
default-deny destination policy, exact-origin matching, port substitution, and
explicit local HTTP opt-in. Resolution tests cover global IPv4 and IPv6 answers,
mixed-answer rejection, transient resolver retry, terminal policy rejection,
and explicit non-global opt-in.
Connection tests prove numeric-address pinning, ordered failover, preservation
of the original TLS identity, TLS-handshake failover, and transport use of the
validated address set.
The absolute monotonic deadline starts before DNS resolution. If the resolver
returns after the budget is exhausted, no connection is attempted; otherwise,
failover receives only the remaining time. The same deadline is carried through
TLS setup, request writes, response headers, and the bounded response-body read.
Every blocking read and write receives only the remaining time, so incremental
progress cannot restart the timeout. An unavailable or invalid monotonic clock
is recorded as a retryable exchange failure instead of leaving the claimed
delivery leased. The synchronous operating-system resolver call itself cannot
be interrupted by this deadline and remains an external boundary.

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
├── retention_policy.py             Guarded terminal-receipt cleanup CLI
├── sqlite_schema.py                Component schema compatibility gate
├── webhook_receiver.py             Local HTTP receiver and request policy
├── webhook_signature.py            HMAC signing and verification primitives
├── webhook_sender.py               Durable HTTPS delivery and attempt history
├── webhook_worker.py               Retry policy and single-job worker orchestration
└── tests/
    ├── test_processing_queue.py    Lease, retry, transition, and recovery tests
    ├── test_webhook_receiver.py    HTTP, persistence, conflict, and race tests
    ├── test_webhook_signature.py   Cryptographic and input-validation tests
    ├── test_storage_failures.py    SQLite failure, retry, and acknowledgement tests
    ├── test_webhook_sender.py      Signing, status policy, and history tests
    └── test_webhook_worker.py      Backoff, redaction, and attempt-budget tests
```

## Threat model and limits

The receiver rejects modified bodies without a valid signature and acknowledges repeated deliveries of a retained event ID as duplicates on one SQLite-backed node.

It does **not** yet provide:

- automatic retention scheduling and physical secure deletion;
- a general database migration framework or downgrade support;
- distributed deduplication across multiple receiver nodes;
- HTTPS termination, external secret management, or production deployment hardening;
- network-layer egress enforcement or a guarantee that an allowlisted hostname's
  globally routable DNS answers are trustworthy;
- a service supervisor, business handler, multi-tenant policy layer, or distributed queue.

A captured valid request can still be replayed after its database record is removed. Any deployment beyond loopback requires TLS and a broader operational security design.

## Engineering notes

- The event ID is read only after signature verification, so it is part of the authenticated body.
- Strict JSON parsing runs only after authentication and rejects duplicate keys recursively. The same parser rejects duplicate key IDs in `WEBHOOK_KEYS`.
- SQLite stores the event ID and a SHA-256 digest of the raw body. This distinguishes an identical retry from conflicting signed content.
- Every store connection verifies SQLite foreign-key enforcement before use. The receipt-to-job relationship is therefore an enforced runtime invariant rather than schema documentation only.
- Test servers bind to `127.0.0.1` and use temporary databases. Tests require no external services or real credentials.
- Liveness intentionally does not query SQLite; readiness does. This distinction
  avoids restarting a healthy process merely because its dependency is down.
- Real webhook secrets must never be committed to source control.
- Key rotation is operator-driven: this project does not fetch keys from a KMS,
  select a sender's active key, or automatically retire old keys.
