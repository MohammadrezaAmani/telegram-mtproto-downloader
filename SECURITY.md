# Security model

## Threat surface

The Worker exposes these routes:

1. `GET/HEAD /<FILE_ID>` — download a Telegram file given its Bot API `file_id`.
2. `GET /health` returns liveness JSON. `GET /diagnostics` returns counters to authenticated operators.
3. `POST /webhook` accepts Telegram message updates authenticated by a shared secret.

Everything else (Telegram credentials, MTProto state, DC topology) is
internal to the Cloudflare account.

## Capability-URL semantics (read this)

**Anyone who obtains a `file_id` can download that file from this service.**
That is the entire point of the interface, and it matches how Bot API
`file_id`s behave elsewhere (any HTTP client can call `getFile` on the official
Bot API with the same id *if it also has the token* — here the token lives
server-side, so the `file_id` alone is the capability). Treat `file_id`s like
signed URLs: never paste them into tickets, logs, or chats you don't trust.
Rate limiting is the only mitigation this service applies on top.

## Secrets

| Secret | Where it lives | Notes |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | Cloudflare Worker secret | Used for Bot API replies and MTProto bot authorization. |
| `TELEGRAM_API_ID` / `TELEGRAM_API_HASH` | Cloudflare Worker secrets | Telegram application identity. |
| `SESSION_ENCRYPTION_KEY` | Cloudflare Worker secret | AES-256-GCM key for session state at rest. |
| `TELEGRAM_WEBHOOK_SECRET` | Cloudflare Worker secret | Authenticates Telegram webhook deliveries. |
| `DIAGNOSTICS_TOKEN` (optional) | Cloudflare Worker secret | Bearer token for `/diagnostics`. |

Rules enforced by the code:

* No secret is ever included in a response, header, redirect, error body, or
  log line. Error bodies carry a fixed code plus a Telegram error *name*
  (e.g. `FILE_REFERENCE_EXPIRED`) — never wire data.
* The session-manager Durable Object's id is derived from the **SHA-256** of
  the bot token (the token itself is never a DO name or storage key).
* `.dev.vars` and its environment-specific variants are ignored by Git.
  `.dev.vars.example` contains placeholders for local development.
* Review retention and access controls for request logs. A request URL can
  contain the file ID, which grants access to the file while its reference is valid.

## Session state at rest

MTProto authorization keys are long-lived credentials for the bot account —
compromise of the DO storage would otherwise allow impersonating the bot. All
persisted authorization records are encrypted with AES-256-GCM using
`SESSION_ENCRYPTION_KEY`. When the session manager cannot decrypt a record,
it starts a new session. Operational counters are stored separately.

## Input validation

* Path must be a single segment matching the Bot API id charset
  (`A-Za-z0-9_-`, 8–512 chars). Nested paths, `%`-traversal, query-based
  path tricks → 404/400 before any Telegram work.
* `file_id` decoding is bounds-checked at every step; trailing bytes,
  unknown versions, unsupported types, and `file_unique_id` shapes are
  rejected with stable error codes.
* Range headers are strictly parsed; multi-range is explicitly rejected.
* `?filename=` is sanitized (path separators, control bytes, `..`, Windows
  device names, length caps) and emitted via RFC 5987 encoding only.

## Abuse controls

* Per-IP token bucket (requests/minute and bytes/minute) in the `RateLimiter`
  DO; both buckets refill continuously.
* Global concurrency cap in the session manager (`MAX_CONCURRENT_DOWNLOADS`)
  — excess downloads get `429` with `Retry-After`, protecting both the DO's
  event loop and Telegram.
* Bounded chunk memory (~1 MiB in flight per download) — no amplification by
  request size.
* `MAX_FILE_SIZE_MB` refuses absurd sizes early.


## Uploader-bot webhook

* Every webhook delivery is authenticated by the
  `X-Telegram-Bot-Api-Secret-Token` header (`TELEGRAM_WEBHOOK_SECRET`,
  registered via `setWebhook secret_token`), compared in constant time after
  hashing — a plain string compare would leak length information in timing.
* Outbound `sendMessage` calls authenticate with the bot token. The Worker
  keeps the token out of public responses and application log messages.
* Bot replies contain only file ids and the public origin. The `filename`
  query parameter they add is sanitized server-side before it reaches any
  header (see `src/http/headers.ts`), so a crafted filename in an update
  cannot inject headers.
* Webhook bodies are capped at 512 KiB; anything larger is rejected before
  parsing.
* Anyone who can talk to your bot in Telegram can obtain download links for
  the files they send it — that is the feature. The resulting links are as
  public as any `file_id` on this deployment.

## What is intentionally NOT protected against

* Credential-holding operators: anyone with the Cloudflare account can read
  secrets and session state by definition.
* Telegram-side outages or floods — surfaced as `502`/`429`, never retried in
  a way that could amplify an attack.
* Files whose `file_id`s leak through *other* channels — this service cannot
  distinguish a "legitimate" file requester from one who obtained the id
  elsewhere.
