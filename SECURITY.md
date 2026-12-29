# Security model

## Threat surface

The public surface is exactly two capabilities:

1. `GET/HEAD /<FILE_ID>` — download a Telegram file given its Bot API `file_id`.
2. `GET /health` — a fixed string; `GET /diagnostics` — counters, admin-gated.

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
| `TELEGRAM_BOT_TOKEN` | Cloudflare Secret Store | Passed once to the session manager for `auth.importBotAuthorization`; never persisted, logged, or echoed. |
| `TELEGRAM_API_ID` / `TELEGRAM_API_HASH` | Cloudflare Secret Store | App identity; treated as sensitive. |
| `SESSION_ENCRYPTION_KEY` | Cloudflare Secret Store | AES-256-GCM key for session state at rest. |
| `DIAGNOSTICS_TOKEN` (optional) | Cloudflare Secret Store | Bearer token for `/diagnostics`. |

Rules enforced by the code:

* No secret is ever included in a response, header, redirect, error body, or
  log line. Error bodies carry a fixed code plus a Telegram error *name*
  (e.g. `FILE_REFERENCE_EXPIRED`) — never wire data.
* The session-manager Durable Object's id is derived from the **SHA-256** of
  the bot token (the token itself is never a DO name or storage key).
* `.dev.vars` (local secrets) is gitignored; `.dev.vars.example` documents
  the shape without real values. CI writes it only from repo secrets.

## Session state at rest

MTProto authorization keys are long-lived credentials for the bot account —
compromise of the DO storage would otherwise allow impersonating the bot. All
persisted session material (auth key, salts, session id, counters) is
encrypted with AES-256-GCM (`SESSION_ENCRYPTION_KEY`) before storage; records
that fail to decrypt (wrong key after rotation) are discarded and the session
is re-established from scratch.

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
* The bot token appears only in the outbound `sendMessage` URL; it is never
  logged, echoed in responses, or included in error bodies.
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
