# Telegram MTProto File Downloader — serverless, Cloudflare Workers only

A production-quality Telegram file downloader with one public interface:

```
GET https://dl.example.com/<FILE_ID>
HEAD https://dl.example.com/<FILE_ID>
```

You paste a **Bot API `file_id`** in the path; the service authenticates to
Telegram over **raw MTProto 2.0** (not the Bot API HTTP download endpoint),
finds the file, and streams it — with full HTTP Range support, bounded memory,
and no servers of your own anywhere.

No VPS. No Docker. No self-hosted Bot API server. No user account, phone
number, or interactive login — the only credential is a **Bot Token** plus your
app's `api_id`/`api_hash`. The user of the URL never provides anything but the
`file_id`: no token, no DC id, no chat id, no message id.

> Architecture, protocol research, and every design decision are documented in
> [RESEARCH.md](./RESEARCH.md). Read it first if you want to know *why*
> anything here is the way it is.

---

## How it works (architecture)

```
           ┌────────────────────────────────────────────────┐
 client ──▶│ Cloudflare Worker (edge)                     │
           │  • validates/decodes the Bot API file_id      │
           │  • Range parsing, headers, rate-limit check   │
           │  • size cache, streaming pass-through        │
           └───────┬────────────────────────┬──────────────┘
                   │ DO RPC                 │ DO RPC
           ┌───────▼───────────┐    ┌───────▼──────────┐
           │ RateLimiter DO    │    │ TelegramSession │
           │ (per-IP buckets) │    │ Manager DO      │
           └───────────────────┘    │  ── one per bot │
                                    │  • raw TCP via  │
                                    │    cloudflare:  │
                                    │    sockets      │
                                    │  • DH handshake │
                                    │  • bot login    │
                                    │  • DC migration │
                                    │  • 1 MiB chunk  │
                                    │    scheduling   │
                                    │  • AES-encrypted│
                                    │    session      │
                                    │    persistence  │
                                    └───────┬─────────┘
                                            │ MTProto 2.0 (abridged, TCP :443)
                                    ┌───────▼─────────┐
                                    │ Telegram DCs    │
                                    └─────────────────┘
```

Key properties:

* **One session manager per bot** (`TelegramSessionManager` Durable Object):
  a single MTProto session is established once and reused for every HTTP
  request — never per-request Telegram logins.
* **Downloads stream**: each active download keeps ~one 1 MiB chunk in
  flight (`ReadableStream` pull model), so memory is bounded no matter the
  file size. Nothing is ever buffered whole.
* **Sessions persist encrypted** (AES-256-GCM with `SESSION_ENCRYPTION_KEY`)
  in Durable Object storage: authorization keys never touch storage or logs
  in plaintext, and DO eviction/redeploy does not force a re-login.
* **Pinned layer 238** schema subset; every constructor id was extracted from
  the official TDLib schema — see `src/mtproto/schema.ts` and RESEARCH.md.
* **Uploader bot built in** (optional; see "Uploader bot" below): Telegram
  POSTs message updates to `POST /webhook` on this same Worker, and the bot
  replies with `https://<this-domain>/<file_id>` links — the exact URL shape
  the download path serves. Same bot token end to end, so the file_ids the
  bot hands out are the ones the MTProto session can download.

## What the service can and cannot do

**Can** (all through a bare `file_id`):
* Photos, thumbnails, profile photos, documents, videos, voice notes, audio,
  animations, stickers, video notes, wallpapers, ringtones — every Bot API
  `file_id` v4 format (and older v2/v3 bodies for documents).
* Files of any size Telegram permits bots to fetch (the Bot API HTTP endpoint
  caps downloads at 20 MB; that limit lives in the Bot API server, not in
  MTProto — see RESEARCH.md §1). 64-bit-safe offsets; Range requests work.
* HTTP `HEAD`, `Range` (single range), `206`, `Content-Range`, `ETag`,
  `Content-Length`, `Accept-Ranges`, safe `Content-Disposition`.

**Cannot** (documented, returned as explicit machine-readable errors — never
silently faked):
* `410 file_reference_expired` — the reference embedded in the file_id has
  expired. Refreshing requires the message object that contained the file,
  which a bare `file_id` does not carry (RESEARCH.md §5.5). Get a fresh
  `file_id` from the Bot API.
* `502 cdn_redirect_unsupported` — Telegram insisted on a CDN download for
  this file (rare for bot-owned files).
* `400/415` for `file_unique_id` values, encrypted/secure/temp files, web
  (URL) locations, and unknown-version ids.
* The original filename is not part of the `file_id` encoding; we synthesize
  a type-based name, and you may pass `?filename=` (sanitized + RFC 5987
  encoded).

**Security note:** anyone who knows a `file_id` can download that file
through this service. Telegram file ids are long unguessable capability
strings, but treat every `file_id` you log or share as a download URL for the
underlying file. Details in [SECURITY.md](./SECURITY.md).

---

## Prerequisites

1. **Cloudflare Workers account** — the default configuration deploys on Free.
   Session Durable Objects have a default CPU budget of 30 seconds per invocation.
   For large downloads that exceed that budget, use Workers Paid and set
   `limits.cpu_ms` in `wrangler.jsonc` up to `300000`.
2. **Node.js ≥ 20** and npm.
3. **A Telegram bot** — talk to [@BotFather](https://t.me/BotFather),
   `/newbot`, copy the token.
4. **Telegram API credentials** — log in at
   [my.telegram.org](https://my.telegram.org) → *API development tools* →
   create an app → copy `api_id` and `api_hash`. (These identify your
   application; the bot logs in with the token, no phone number involved.)
5. **A file_id to download** — the file must be one the *bot* can access: send
   any file to the bot (or to a chat the bot is in) and read the `file_id`
   from the Bot API update/payload.

## Setup

```bash
git clone <this-repo> telegram-mtproto-file-downloader
cd telegram-mtproto-file-downloader
npm install
npx wrangler login
```

Create the four required secrets (stored in Cloudflare, never in git):

```bash
npx wrangler secret put TELEGRAM_BOT_TOKEN     # paste the @BotFather token
npx wrangler secret put TELEGRAM_API_ID         # e.g. 1234567
npx wrangler secret put TELEGRAM_API_HASH       # 32 hex chars
npx wrangler secret put SESSION_ENCRYPTION_KEY  # generate: node scripts/gen-session-key.mjs
```

Optional:

```bash
npx wrangler secret put DIAGNOSTICS_TOKEN       # enables /diagnostics (see below)
```

Non-secret tunables live in `wrangler.jsonc` under `vars` (see table below).

## Run the feasibility PoC first (recommended)

The repository ships the §3 proof-of-concept as its own Worker:

```bash
cp .dev.vars.example .dev.vars       # fill in your real credentials
npx wrangler secret put POC_FILE_ID -c poc/wrangler.jsonc   # or put it in .dev.vars
npm run dev:poc                      # local workerd, real Telegram TCP
# open http://127.0.0.1:8787/poc
```

`GET /poc` runs, against production Telegram: TCP socket → DH handshake →
`auth.importBotAuthorization` (with `USER_MIGRATE` following) → `file_id`
decode → `InputFileLocation` construction → `upload.getFile` → first-chunk
SHA-256. Every step is timed and reported; failures say exactly which step
broke. Deploy it with `npm run deploy:poc` to prove production-Cloudflare
TCP connectivity before deploying the main worker.

## Deploy

```bash
npm run deploy          # wrangler deploy (production)
```

Attach a custom domain in the Cloudflare dashboard (Workers → your worker →
*Settings → Domains & Routes*) or use the `workers.dev` URL. No route
rewrites are needed — the file id is the first path segment.

## Configuration reference

Secrets (`wrangler secret put`, never in code):

| Name | Meaning |
|---|---|
| `TELEGRAM_BOT_TOKEN` | Bot token from @BotFather |
| `TELEGRAM_API_ID` | `api_id` from my.telegram.org |
| `TELEGRAM_API_HASH` | `api_hash` from my.telegram.org |
| `SESSION_ENCRYPTION_KEY` | base64 of 32 random bytes; encrypts MTProto session state at rest |
| `DIAGNOSTICS_TOKEN` (optional) | bearer token required by `/diagnostics` |

Vars (`wrangler.jsonc`, non-secret):

| Name | Default | Meaning |
|---|---|---|
| `MAX_CONCURRENT_DOWNLOADS` | `8` | simultaneous streams per session manager |
| `MAX_FILE_SIZE_MB` | `4000` | refuse larger files early |
| `RATE_LIMIT_RPM` | `60` | requests per IP per minute (0 disables) |
| `RATE_LIMIT_BYTES_PER_MIN` | `268435456` | bytes per IP per minute (0 disables) |
| `DIAGNOSTICS_ENABLED` | `false` | also needs `DIAGNOSTICS_TOKEN` + bearer header |
| `DEFAULT_CACHE_CONTROL` | `private, max-age=0` | emitted on file responses |
| `SESSION_DO_SHARDS` | `1` | >1 creates additional independent session managers |

## Using the service

```bash
# metadata only (probe does a bounded binary search for the size, then caches it)
curl -I https://dl.example.com/AgACAgIAAxkBAAK...

# full download
curl -O https://dl.example.com/AgACAgIAAxkBAAK...

# ranges work on any tool
curl -r 1000000-1999999 -o part.bin https://dl.example.com/AgACAgIAAxkBAAK...
curl -r -5000 https://dl.example.com/AgACAgIAAxkBAAK...      # last 5000 bytes
curl -H 'Range: bytes=0-1023' https://dl.example.com/<FILE_ID>

# optional nicer filename (sanitized; RFC 5987 encoded)
curl -OJ 'https://dl.example.com/<FILE_ID>?filename=report.pdf'
```

Response headers on success: `Content-Type` (from Telegram's per-file type
hint when available, else a sensible mapping), `Content-Length`,
`Accept-Ranges: bytes`, `ETag`, `Content-Disposition`,
`Cache-Control` (configurable), `Content-Range` on `206`.

Errors are always `application/json` with `{ "error": "<stable-code>", "message": "..." }`
and an appropriate status (`400/410/413/415/416/429/502/503`).

`GET /health` returns `{"status":"ok"}` with no internals; `GET /diagnostics`
requires `DIAGNOSTICS_ENABLED=true`, a `DIAGNOSTICS_TOKEN` secret, and an
`Authorization: Bearer <token>` header, and returns counters only — never
credentials, session material, or DC addresses.

## Uploader bot: send a file in Telegram, get a link back

The same Worker also runs the *other half* of the flow: a small bot that
replies to files with download links pointing at this same deployment. Send
your bot a document, photo, video, audio track, voice message, video note or
sticker in a private chat and it answers with `https://<your-domain>/<file_id>`
— a URL this same Worker then serves over MTProto, with the same Range support.

Why the same token matters: Bot API `file_id`s are **bound to the bot that
received the file** — the access hash embedded in them is issued per-bot. The
downloader logs in as the same bot (`auth.importBotAuthorization` with the
same `TELEGRAM_BOT_TOKEN`), so the file locations inside the file_ids your
bot hands out are exactly the ones Telegram will serve. One bot, one token,
end to end; that is also why a `file_id` obtained through a *different* bot
will not download from this deployment.

### Enabling it

The bot needs public HTTPS (Telegram pushes updates to a webhook), so enable
it after deploying:

```bash
# 1. Generate a webhook secret (Telegram echoes it on every update)
openssl rand -hex 32

# 2. Bind it in production, and put it in .dev.vars for local runs
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET

# 3. Deploy, then register the webhook with Telegram
npm run set-webhook -- https://dl.example.com

# inspect the registration at any time
npm run set-webhook -- --info
```

Now open Telegram, send your bot a file, and it replies:

```text
report.pdf (2.4 MB)

https://dl.example.com/BQACAgIAAx0AAgAD-random-file-id-xyz123?filename=report.pdf

Anyone with this link can download the file. If it starts returning HTTP
410, Telegram has expired the file reference — send me the file again for a
fresh link.
```

Notes and limits:

* `/webhook` is a reserved path on the download domain. Real file ids are
  base64url and never that string, and file downloads are GET/HEAD only, so
  there is no collision.
* Replies are delivered with the plain Bot API `sendMessage` to the chat the
  file arrived in (works for groups too, if the bot may post there). Link
  previews are disabled so Telegram's previewer never fetches our download
  URLs.
* The webhook is authenticated by the `X-Telegram-Bot-Api-Secret-Token`
  header, compared in constant time; the bot token is used only in the
  outbound Bot API call and never appears in responses or logs.
* If delivering a reply fails, the worker answers Telegram with `5xx`, which
  makes Telegram redeliver the update — the reply is retried, and a rare
  duplicate reply is possible (update-id dedup is not implemented).
* Update kinds the bot does not act on (edited messages, callback queries)
  are acknowledged with `200` so Telegram does not redeliver them.

## Local development & testing

```bash
npm run dev            # wrangler dev (needs .dev.vars for real requests)
npm run typecheck      # tsc --noEmit
npm run lint           # eslint
npm test               # everything runnable in this environment
```

The test suite runs **inside the real workerd runtime** via the Cloudflare
Vitest plugin (real `cloudflare:sockets`, real Durable Objects), in three
tiers:

1. **Unit** (`tests/unit/`): AES-256/IGE against NIST FIPS-197 vectors, an
   OpenSSL ECB oracle and the independent `@cryptography/aes` IGE oracle;
   DH math, Pollard rho, abridged framing, TL codec, `file_id` codec
   round-trips, Range parsing, header hygiene, error mapping.
2. **Live, credential-free** (`tests/integration/01-handshake.live.test.ts`):
   performs the full anonymous MTProto handshake plus an encrypted-session
   RPC round trip against **production Telegram DC2** — no secrets needed.
   This is the project's wire-correctness gate.
3. **Live, credentialed** (`tests/worker/live-download.credentialed.test.ts`):
   real bot login through the Durable Object, real `upload.getFile` of
   fixture files (~1 MiB / ~20 MiB / ~100 MiB), full/range/resume/concurrent
   downloads, cancellation, invalid ranges. Skipped automatically when
   secrets are absent — **run these yourself with a real bot before relying
   on the service** (CI runs them when the repo has the secrets configured).

### Testing with a real bot (recommended once, ~10 minutes)

```bash
# 1. Let the bot post to some chat of yours (send it /start first)
export TELEGRAM_BOT_TOKEN="123:abc..."
export CHAT_ID="123456789"

# 2. Upload fixtures + print TEST_FILE_ID_* lines
npm run fixtures

# 3. Merge into .dev.vars with your other secrets, then:
npx vitest run tests/worker/live-download.credentialed.test.ts
```

Fixtures are files the **bot itself** uploaded, so the resulting `file_id`s
are always valid for your bot. Regenerate them if Telegram reports
`file_reference_expired` for old ones.

## Performance and limits (measured and documented, not invented)

* **Throughput**: bounded by pure-TS AES-256-IGE and per-DC socket concurrency.
  The Worker streams large files in parts of up to 128 MiB so each part has
  its own Durable Object CPU budget.
* **Memory**: ~1–2 MiB per active download (one 1 MiB chunk in flight plus
  overhead), against the 128 MiB isolate budget; the DO bounds concurrency.
* **File size ceiling**: 64-bit offsets throughout; the config default
  (`MAX_FILE_SIZE_MB=4000`) matches TDLib's own cap. The *practically
  verified* ceiling is whatever your fixtures prove — start conservative.
* **First request latency**: the first `file_id` for a file triggers a size
  probe using 4 KiB samples. Subsequent requests reuse the cached size.
* **Telegram-side rate limits** (`FLOOD_WAIT`) map to HTTP 429 with
  `Retry-After`. We do not promise throughput beyond what Telegram allows.

## Troubleshooting

| Symptom | Cause → fix |
|---|---|
| Deploy fails: `CPU limits are not supported for the Free plan [code: 100328]` | Remove the `limits.cpu_ms` override to deploy with the default CPU budgets. Workers Paid supports a custom CPU budget for larger downloads. |
| `503 service_unconfigured` | Secrets missing → `npx wrangler secret put ...` for all four names |
| `410 file_reference_expired` | The file_id is old → fetch a fresh one from the Bot API (we cannot refresh it from a bare file_id by design) |
| `429` with `Retry-After` | Telegram flood limit or our per-IP limiter → wait, or raise `RATE_LIMIT_*` |
| `400 file_id_invalid` | Not a Bot API file_id (e.g. a `file_unique_id`), or truncated |
| `415 file_id_unsupported` | Encrypted/secure/temp/web locations can't be fetched via MTProto by design |
| `416 range_not_satisfiable` | Range starts past EOF → check `Content-Length` via HEAD first |
| `502 cdn_redirect_unsupported` | Telegram wants this file from a CDN DC (rare for bot files) |
| Handshake tests fail in CI | Outbound TCP to Telegram IPs is blocked on that runner — check the network allowlist |
| Downloads truncated mid-stream | DO eviction or client drop → resume with `Range`; the service fully supports it |

## Cost considerations (Cloudflare pricing as of writing)

* Workers Paid: ~$5/mo + request/CPU usage. Streaming 100 GB ≈ 100M requests
  is *not* the model — expect the notable cost driver to be **CPU time**
  (gradients by class) and **Durable Object duration** (open sockets bill
  duration up to 15 min per connection) — keep `MAX_CONCURRENT_DOWNLOADS`
  modest and enable fewer, larger requests rather than many tiny ranged ones.
* DO storage: session state is a few KiB; the permanent per-file size cache
  is ~100 bytes/file. Negligible until millions of distinct files.
* Egress from Workers is free — the traffic that matters is *inbound to the
  client*, which Cloudflare does not bill per-byte for Workers.

## Security model

See [SECURITY.md](./SECURITY.md). Highlights: token/API secrets stay in
Cloudflare Secret Store; authorization keys are encrypted at rest; the public
endpoint exposes zero Telegram internals (no DC addresses, no token fragments,
no session data); every input is charset- and length-validated; errors are
stable Problem-JSON codes; a public file_id endpoint is by definition a
capability URL — protect file_ids accordingly.

## License

MIT — see [LICENSE](./LICENSE).
