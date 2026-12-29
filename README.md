# Telegram MTProto Downloader

A Telegram bot and HTTP file downloader that run on Cloudflare Workers. Send the bot a file and it replies with a link. When someone opens that link, the Worker streams the file from Telegram over MTProto.

The bot runs as a Cloudflare webhook. Your computer is needed only for development and deployment. In production, Cloudflare handles the bot replies, the Telegram connection, and the download traffic.

## What it supports

- Documents, photos, videos, animations, audio files, voice messages, video notes, and stickers.
- Bot API `file_id` links for files available to the same bot.
- Full downloads, metadata with `HEAD`, and resumable downloads with a single HTTP byte range.
- Large files above the hosted Bot API `getFile` download limit, up to the configured ceiling of 4,000 MiB by default.
- An optional diagnostics endpoint and per-IP rate limits.

The deployed configuration uses SQLite-backed Durable Objects and Cloudflare's default CPU budgets. Large responses are streamed through separate Durable Object requests of up to 128 MiB. Real-world throughput depends on Telegram and the Workers plan. Telegram CDN redirects, encrypted or secret-chat files, generated URL locations, and multipart ranges are unsupported.

## How it works

```text
Send a file in Telegram
  Telegram Bot API -> POST /webhook -> reply with an HTTPS download link

Open a download link
  Browser -> Cloudflare Worker -> session Durable Object -> Telegram MTProto
  Browser <- Cloudflare Worker <- streamed file bytes
```

The webhook extracts the `file_id` and replies without reading the file contents. The download handler decodes the ID, validates the requested range, and streams bytes from Telegram. A session Durable Object manages Telegram authorization and caches file sizes. A separate Durable Object rate-limits downloads. Files are fetched on demand. Cloudflare Durable Object storage holds session state, file metadata, and rate-limit counters.

**Treat each download link as a secret.** Anyone with the link can try to download the file. The link can stop working when Telegram expires the embedded file reference. Send the file to the bot again to obtain a fresh link.

## Deploy to Cloudflare

### 1. Get the prerequisites

- Node.js 24 LTS and npm. Node.js 22.19 or newer in the 22.x line also works.
- A Cloudflare account with Workers and Durable Objects enabled.
- A Telegram bot token from [@BotFather](https://t.me/BotFather).
- An app `api_id` and `api_hash` from **API development tools** at [my.telegram.org](https://my.telegram.org/).

```sh
git clone https://github.com/MohammadrezaAmani/telegram-mtproto-downloader.git
cd telegram-mtproto-downloader
npm ci
npx wrangler login
```

### 2. Create the Worker and add its secrets

```sh
npm run deploy
```

Save the HTTPS origin printed by Wrangler. Use its `workers.dev` origin or attach a custom domain to the Worker through **Settings → Domains & Routes** in Cloudflare.

Set the following secrets by pasting values into the Wrangler prompts:

```sh
npx wrangler secret put TELEGRAM_BOT_TOKEN
npx wrangler secret put TELEGRAM_API_ID
npx wrangler secret put TELEGRAM_API_HASH

node scripts/gen-session-key.mjs
npx wrangler secret put SESSION_ENCRYPTION_KEY

openssl rand -hex 32
npx wrangler secret put TELEGRAM_WEBHOOK_SECRET
```

Keep the session key stable across deployments so the Worker can read existing session records. Wrangler applies updates from `secret put` to the Worker. Store secret values in Cloudflare bindings and keep local copies in the ignored `.dev.vars` file. [Cloudflare Workers secrets](https://developers.cloudflare.com/workers/configuration/secrets/)

### 3. Register the Telegram webhook

Copy the template into a new local file:

```sh
cp -n .dev.vars.example .dev.vars
chmod 600 .dev.vars
```

Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_WEBHOOK_SECRET` in `.dev.vars` to the same values bound to the Worker. The registration script also accepts these values through its environment.

```sh
npm run set-webhook -- https://your-worker.your-subdomain.workers.dev
npm run set-webhook -- --info
curl -fsS https://your-worker.your-subdomain.workers.dev/health
```

Telegram allows one webhook URL per bot. Registering this URL replaces the previous webhook. Send `/start` and then a small test file to your bot. Open the link it returns and confirm that the downloaded file matches.

### GitHub Actions

**CI** runs on pushes to `main` or `develop` and on pull requests. It installs the locked dependencies, type-checks and lints the project, runs deterministic tests, and checks the Wrangler bundle. You can manually run CI with the live Telegram handshake tests enabled.

**Deploy** is a manual workflow for `main`. Complete the first Cloudflare deployment and bind the Telegram secrets before using it. In GitHub, add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` under **Settings → Secrets and variables → Actions**. Use an account-scoped Cloudflare API token with permission to deploy the Worker. Then run **Actions → Deploy → Run workflow** on `main`. The workflow checks the required Worker secret names before publishing.

## HTTP API

| Method and path | Behavior |
| --- | --- |
| `GET /<FILE_ID>` | Downloads the file. Returns `200 OK`, or `206 Partial Content` for a valid byte range. |
| `HEAD /<FILE_ID>` | Returns download headers, including the file size. |
| `POST /webhook` | Accepts Telegram updates authenticated with the configured webhook secret. |
| `GET /health` | Returns liveness JSON with the service version. |
| `GET /diagnostics` | Returns session-manager counters when enabled and authenticated. |

Replace the placeholders before running these examples:

```sh
ORIGIN='https://your-worker.your-subdomain.workers.dev'
FILE_ID='your-file-id'

curl -I "$ORIGIN/$FILE_ID"
curl -fOJ "$ORIGIN/$FILE_ID?filename=report.pdf"
curl -f -r 0-1023 -o first-kib.bin "$ORIGIN/$FILE_ID"
curl -f -C - -o download.bin "$ORIGIN/$FILE_ID"
```

The optional `filename` query parameter sets the suggested local filename. File responses are sent as attachments. The Worker accepts open-ended and suffix ranges as well as explicit start/end offsets.

## Configuration

### Worker secrets

| Name | Purpose |
| --- | --- |
| `TELEGRAM_BOT_TOKEN` | Telegram Bot API replies and MTProto bot authorization. |
| `TELEGRAM_API_ID` | Telegram application ID. |
| `TELEGRAM_API_HASH` | Telegram application hash. |
| `SESSION_ENCRYPTION_KEY` | Base64-encoded random 32-byte key for encrypted session storage. |
| `TELEGRAM_WEBHOOK_SECRET` | Shared secret for Telegram's `X-Telegram-Bot-Api-Secret-Token` header. Required for the bot webhook. |
| `DIAGNOSTICS_TOKEN` | Optional bearer token for diagnostics. |

### Wrangler variables

| Name | Default | Purpose |
| --- | --- | --- |
| `MAX_CONCURRENT_DOWNLOADS` | `8` | Maximum active download streams per session manager. |
| `MAX_FILE_SIZE_MB` | `4000` | Maximum file size in MiB. |
| `RATE_LIMIT_RPM` | `60` | Download requests per IP per minute. Set to `0` to disable this bucket. |
| `RATE_LIMIT_BYTES_PER_MIN` | `268435456` | Refill capacity for the approximate per-IP byte bucket. Set to `0` to disable this bucket. |
| `DIAGNOSTICS_ENABLED` | `false` | Enables diagnostics when `DIAGNOSTICS_TOKEN` is set. |
| `DEFAULT_CACHE_CONTROL` | `private, max-age=0` | Cache policy for downloads. |
| `SESSION_DO_SHARDS` | `1` | Reserved for future sharding. Current requests use shard zero. |

To enable diagnostics, set `DIAGNOSTICS_ENABLED` to `true`, configure `DIAGNOSTICS_TOKEN` in Wrangler, and redeploy. Pass the token in an `Authorization: Bearer …` header.

## Local development and tests

Use `.dev.vars.example` as a template. Fill in the four MTProto secrets for local downloads and add the webhook secret when testing Telegram updates.

```sh
npm ci
npm run dev
npm run check
npm test
npm run deploy:dry
```

| Command | Scope |
| --- | --- |
| `npm run test:unit` | Protocol, file ID, range, download, and bot unit tests. |
| `npm run test:worker` | HTTP and webhook tests in the Workers runtime. |
| `npm run test:live` | Live Telegram handshake and RPC connectivity tests. Requires outbound TCP to Telegram. |
| `npm run test:live-credentialed` | Real MTProto bot login and download tests. Requires local secrets and same-bot fixture IDs for download cases. |
| `npm run dev:poc` | Standalone connectivity probe in [poc/](poc/). |

For the credentialed tests, use a test bot and send it disposable files. Copy their raw `file_id` values from its links into `TEST_FILE_ID_1MB`, `TEST_FILE_ID_20MB`, and `TEST_FILE_ID_100MB` in `.dev.vars` as available. Missing fixture IDs skip their corresponding download tests. The hosted Bot API can reject oversized fixture uploads, so send large fixtures using a Telegram client.

### Project layout

| Path | Contents |
| --- | --- |
| [`src/index.ts`](src/index.ts) and [`src/http/`](src/http/) | HTTP routing, file responses, range handling, and download streaming. |
| [`src/bot/`](src/bot/) | Webhook authentication, update parsing, and bot replies. |
| [`src/do/`](src/do/) | Session management, encrypted storage, and rate limiting. |
| [`src/fileid/`](src/fileid/) | Telegram Bot API file ID decoding. |
| [`src/mtproto/`](src/mtproto/) and [`src/telegram/`](src/telegram/) | MTProto transport, Telegram authorization, and file RPCs. |
| [`tests/`](tests/) | Unit, Worker, and live integration tests. |

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Wrangler error `100328` on Workers Free | Remove any custom `limits.cpu_ms` override from Wrangler. The default configuration uses Cloudflare's default CPU limits. |
| `503 service_unconfigured` | Check the required MTProto secret names with `npx wrangler secret list`. |
| The bot receives messages but does not reply | Run `npm run set-webhook -- --info` and check the URL, pending updates, and last delivery error. Confirm the local webhook secret matches the Worker binding. |
| Telegram cannot resolve the webhook hostname | Verify the hostname and HTTPS route first. If DNS still fails at registration, Telegram supports the `setWebhook` `ip_address` option. Update a pinned address if the endpoint moves. |
| `400 file_id_invalid` or `file_id_version` | Use a full `file_id` from the same bot and check that the link was copied intact. A `file_unique_id` is an identity value for deduplication. |
| `410 file_reference_expired` | Send the file to the bot again for a new link. |
| `416 range_not_satisfiable` | Use `HEAD` to check the file size and request a range within it. |
| `429 rate_limited` or `flood_wait` | Wait for the interval in `Retry-After` before retrying. |
| A download stops partway through | Resume with a byte range. If the file reference has expired, get a new link first. |

Cloudflare limits, quotas, and pricing depend on the plan. [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) · [Durable Object limits](https://developers.cloudflare.com/durable-objects/platform/limits/) · [Telegram Bot API](https://core.telegram.org/bots/api)

## Security and license

See [SECURITY.md](SECURITY.md) for credential handling, public-link semantics, and operational considerations. [RESEARCH.md](RESEARCH.md) records the project's protocol notes.

Released under the [MIT License](LICENSE).
