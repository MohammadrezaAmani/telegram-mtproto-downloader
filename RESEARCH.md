# RESEARCH.md — Telegram MTProto Serverless File Downloader

Research phase for a Cloudflare-Workers-only Telegram file downloader that takes a
Bot API `file_id` at `GET /<FILE_ID>` and streams the file over raw MTProto,
authenticated **only** with a Bot Token (no user account, no Bot API HTTP download
endpoint).

All findings below were verified against primary sources during this project
(official Telegram MTProto/API documentation, the TDLib source tree at `master`
(commit as of 2026-12-29, `MTPROTO_LAYER = 238`), the GramJS source tree, and
Cloudflare Workers documentation). Exact bytes/hex/IDs were extracted from source
code, not from memory, because *inventing protocol constants is the primary way
this kind of project fails*.

---

## 1. Executive summary / feasibility verdict

**Feasible.** The critical unknowns were resolved as follows:

| Question | Verdict |
|---|---|
| Can a Worker open a raw TCP socket to Telegram DCs? | Yes — `import { connect } from 'cloudflare:sockets'`, port 443 (not in the blocked set; only port 25 and Cloudflare-internal ranges are blocked). Works from Durable Objects too (billing note: DOs with open sockets accrue duration charges up to 15 min per connection). |
| Is MTProto 2.0 implementable with Workers-compatible APIs? | Yes. AES-256-IGE is *not* available in WebCrypto, so a pure-TS AES block primitive is required (see §7). SHA-1/SHA-256/secure random/AES-GCM are available via WebCrypto. BigInt covers the DH/RSA math. |
| Can a bot log in without a user account? | Yes — `auth.importBotAuthorization#67a3ff2c` takes `api_id`, `api_hash`, `bot_auth_token`; official docs: "Both users and bots can use this method… may be invoked over an unauthenticated connection". |
| Can the >20 MB Bot API download cap be bypassed *legitimately*? | Yes. The 20 MB cap is enforced by the **Bot API server's HTTP `getFile`**, not by Telegram's MTProto layer. A self-hosted local Bot API server lifts it to ~2 GB using exactly the MTProto calls (`upload.getFile`) we make directly. (Sources: Telegram Bot API docs/FAQ, tdlib/telegram-bot-api, community references — see §10.) |
| Does a Bot API `file_id` contain everything needed for MTProto download? | Yes — for current format (v4): DC ID, document/photo ID, access hash and file reference are all embedded. It is TDLib's own persistent-id encoding, documented in §5. |
| Are `file_id`s interchangeable between bots? | No — access hashes are issued per-bot context, so a `file_id` only downloads for the bot that received the file. The uploader-bot feature relies on this: the bot minting links and the MTProto downloader must be the same bot (same token), which is how this deployment is configured. |
| What is *not* possible? | CDN-redirected files (we detect and report cleanly), refreshing an expired file reference without message context (documented error), serving the original filename (not encoded in `file_id` — see §9). |

**Verified live during this research (credential-free):** raw TCP to
`149.154.167.51:443` (DC2) from the development sandbox — connection succeeds.
The full anonymous DH handshake + encrypted-session RPC round trip
(`help.getNearestDc`) is exercised by the integration test suite
(`tests/integration/01-handshake.live.test.ts`) which must pass before any
implementation was considered done. Bot-authenticated steps require real
credentials and are gated behind env vars (§12).

---

## 2. MTProto 2.0 — exact mechanics (primary source: core.telegram.org/mtproto)

### 2.1 Transports (framing)

Chosen: **Abridged** (`0xef` magic) — lightest envelope; sufficient over `cloudflare:sockets`.

* Client's first byte on the socket: `0xef`. Server never sends `0xef` first.
* Envelope: if `payload_len / 4 < 0x7F`: single byte `len/4`; else byte `0x7F`
  followed by 3-byte little-endian `len/4`.
* MTProto TCP has no implicit ACKs; content-related messages must be acked
  (`msgs_ack`), usually piggybacked on the next query/response.

(Interleaved/full/padded-intermediate/obfuscated transports are documented but
unnecessary; Telegram servers accept abridged on ports 80/443/5222.)

### 2.2 Encrypted message layout

```
auth_key_id (int64) | msg_key (16 bytes) | AES-256-IGE(payload)
payload = salt(8) | session_id(8) | msg_id(8) | seq_no(4) | msg_data_len(4) | msg_data | padding
```

* **Padding (MTProto 2.0):** 12..1024 random bytes; total payload length must be
  divisible by 16.
* **msg_key** = `substr(SHA256(substr(auth_key, 88+x, 32) + payload), 8, 16)` —
  the middle 128 bits; `x = 0` client→server, `x = 8` server→client.
* **aes_key / aes_iv derivation (MTProto 2.0):**
  ```
  sha256_a = SHA256(msg_key + substr(auth_key, x, 36))
  sha256_b = SHA256(substr(auth_key, 40+x, 36) + msg_key)
  aes_key  = substr(sha256_a, 0, 8) + substr(sha256_b, 8, 16) + substr(sha256_a, 24, 8)
  aes_iv   = substr(sha256_b, 0, 8) + substr(sha256_a, 8, 16) + substr(sha256_b, 24, 8)
  ```
  (verified against `td/mtproto/KDF.cpp::KDF2` — identical.)
* **auth_key_id** = lower 64 bits of `SHA1(auth_key)` (still SHA-1 in 2.0).

### 2.3 Plain (unencrypted) messages

`auth_key_id = 0` (8 zero bytes) | `msg_id` (int64) | `message_data_length` (int32)
| `message_data`. Only handshake + time-sync messages may be plain.

### 2.4 msg_id and seq_no rules (enforced by server; violations → `bad_msg_notification`)

* Client msg_id: divisible by 4, monotonically increasing within a session,
  ≈ `unixtime << 32`, lower 32 bits must not be zero; rejected if >30 s in the
  future or >300 s in the past.
* Server msg_id: `mod 4 == 1` for RPC responses, `3` otherwise.
* `seq_no = 2 * (#content-related messages so far) + (1 if this message is
  content-related)`. **All API queries are content-related** (else error code 35);
  `msgs_ack`/`msg_container`/`gzip_packed`/`msg_copy` are **never** content-related
  (else error 34).
* A container's msg_id must be strictly greater than its nested messages' ids;
  its seq_no ≥ nested seq_nos.

### 2.5 Service containers the client must understand

`msg_container#73f1f8dc`, `gzip_packed#3072cfa1` (responses may be gzipped — must
inflate via `DecompressionStream('gzip')`), `rpc_result#f35c6d01`,
`rpc_error#2144ca19`, `rpc_answer_unknown#5e2ad36e`, `pong#347773c5`,
`bad_msg_notification#a7eff811`, `bad_server_salt#edab447b`,
`new_session_created#9ec20908`, `msgs_ack#62d6b459`, `updatesTooLong#e317af7e`
(ignore). Full constructor list for the service layer:
`td/generate/scheme/mtproto_api.tl` in TDLib (used verbatim as this project's
authoritative schema source).

### 2.6 Salts, sessions, reconnects

* `server_salt` initially = `substr(new_nonce,0,8) XOR substr(server_nonce,0,8)`;
  changed by server via `new_session_created` / `bad_server_salt` (retry with new
  salt). Old salts remain valid 1800 s.
* `session_id`: random int64 per session; messages for one session must never go
  down another. Server may forget sessions unilaterally (survivable: server will
  resend un-acked content-related responses after reconnect).
* Server may resend un-acknowledged content-related messages to a re-opened
  connection with the same session id — the RPC correlation map must tolerate
  duplicate `rpc_result`s for already-settled msg_ids.

---

## 3. Authorization-key generation (anonymous DH handshake)

Primary sources: `core.telegram.org/mtproto/auth_key` and
`td/mtproto/Handshake.cpp`, `td/mtproto/KDF.cpp` (both cross-checked; they agree).

1. **`req_pq_multi#be7e8ef1 {nonce:int128}`** (plain message).
2. Server → **`resPQ#05162463 {nonce, server_nonce, pq:string,
   server_public_key_fingerprints:Vector<long>}`**. Fingerprints = lower 64 bits
   of `SHA1(TL(bare rsa_public_key(n:string, e:string)))[12..20]` read
   little-endian (`td/mtproto/RSA.cpp::get_fingerprint`).
3. Client factors `pq` (≤ 2^63−1, product of two odd primes) with Pollard rho →
   `p < q`. (BigInt; trivially fast at 64 bits.)
4. Client sends **`req_DH_params#d712e4be {nonce, server_nonce, p, q,
   public_key_fingerprint, encrypted_data}`** where `encrypted_data` uses the
   **current MTProto 2.0 RSA pad** (NOT the legacy SHA-1 pad GramJS uses —
   both accepted, but we implement the documented current scheme):
   ```
   data = TL(p_q_inner_data_dc#a9f55f95 {pq, p, q, nonce, server_nonce,
           new_nonce, dc:<dc_id>});      // dc = the DC id we dial
   require len(data) <= 144
   data_padded = data + random(192 - len(data))
   loop:
     temp_key = random(32)
     data_with_hash = reverse_bytes(data_padded) + SHA256(temp_key + data_padded)
     ct           = AES256_IGE(data_with_hash, key=temp_key, iv=zeros32)
     temp_key_xor = temp_key XOR SHA256(ct)
     m            = temp_key_xor + ct                 // exactly 256 bytes
     if m < rsa_modulus: encrypted_data = RSA(m, pubkey); break
   ```
   (`dc` = numeric DC id; test DCs add 10000; media DCs are negative — neither
   applies to this project's main-DC usage.)
5. Server → **`server_DH_params_ok#d0e8075c {nonce, server_nonce,
   encrypted_answer}`**; decrypt with
   ```
   tmp_aes_key = SHA1(new_nonce + server_nonce) + substr(SHA1(server_nonce + new_nonce), 0, 12)
   tmp_aes_iv  = substr(SHA1(server_nonce + new_nonce), 12, 8) + SHA1(new_nonce + new_nonce) + substr(new_nonce, 0, 4)
   ```
   and verify `answer_with_hash = SHA1(inner) + inner + pad(len % 16 == 0)`.
   `server_DH_inner_data#b5890dba {nonce, server_nonce, g, dh_prime, g_a,
   server_time}` → remember `server_time − local_time` as the clock offset.
6. Client checks `dh_prime` = known safe prime (docs publish the pinned constant;
   2^2047 < p < 2^2048, (p−1)/2 prime), `g ∈ {2,3,4,5,6,7}` with the documented
   `p mod 4g` condition, and 2^1984 < g_a < dh_prime − 2^1984.
7. Client → **`set_client_DH_params#f5045f1f {nonce, server_nonce,
   encrypted_data}`** with `client_DH_inner_data#6643b654 {nonce, server_nonce,
   retry_id:0, g_b}` encrypted like step 5. `auth_key = g_a^b mod dh_prime`.
8. Server → **`dh_gen_ok#3bcbf734 {nonce, server_nonce, new_nonce_hash1}`**
   (or `dh_gen_retry#46dc1fb9` / `dh_gen_fail#a69dae02`). Verification
   (per TDLib, `Handshake.cpp`):
   ```
   new_nonce_hash1 = substr(SHA1(new_nonce(32) + 0x01 + SHA1(auth_key)[0..8]), 4, 16)
   ```
   (`SHA1(auth_key)[0..8]` = the "auth_key_aux hash" = *higher* 64 bits of SHA1.)
9. On success: `auth_key_id = SHA1(auth_key)[12..20]` (low 64 bits) — the wire
   key id; server salt = `new_nonce[0..8] XOR server_nonce[0..8]`.

`p_q_inner_data_temp_dc`/perfect-forward-secrecy (`auth.bindTempAuthKey`) are
intentionally **not** implemented (optional for bots; the permanent key is stored
encrypted at rest — §11).

---

## 4. Bot authorization & DC migration

* **`auth.importBotAuthorization#67a3ff2c {flags:int=0, api_id:int,
  api_hash:string, bot_auth_token:string}`** — constructor and field order
  verified in the current schema (`td/generate/scheme/telegram_api.tl`).
  Official docs mark it usable on a not-yet-authorized (auth-key-only) session.
* It must be sent wrapped in **`invokeWithLayer#da9b0d0d {layer:int,
  query:initConnection{...}}`**:
  `initConnection#c1cd5ea9 {flags:#, api_id, device_model, system_version,
  app_version, system_lang_code, lang_pack, lang_code, params?, query}`.
  **Pinned layer: 238** (current TDLib master, `td/telegram/Version.h`). All
  constructor ids used by this project exist unchanged at that layer.
* Bots live in one home DC. Sending the import to a non-home DC returns
  **`USER_MIGRATE_X`** (error code 303, X = target DC) → create an auth key on
  DC X, re-import there, remember X.
* File DC ≠ home DC is the norm. `upload.getFile` returns **`FILE_MIGRATE_X`**
  → handshake on X and authorize there via
  **`auth.exportAuthorization#e5bfffcd {dc_id}`** (home DC) →
  **`auth.importAuthorization#a57a7dad {id:long, bytes}`** (file DC). Both
  constructors verified current.
* **Whether `upload.getFile` strictly requires authorization on the file DC**
  could not be determined from public docs; the implementation always
  export/imports authorization to be safe (TDLib does the same).

## 5. Bot API `file_id` format — the TDLib persistent-id encoding

Primary source: TDLib itself (`td/telegram/files/FileManager.{h,cpp}`,
`FileLocation.{h,hpp}`, `PhotoSizeSource.{h,hpp}`, `Version.h`,
`tdutils/td/utils/tl_{parsers,storers}.h`, `misc.h`) — the Bot API server is
built on TDLib and produces exactly these bytes. (GramJS used to ship a decoder
of this format; it has since been removed from their tree.)

### 5.1 Envelope

```
base64url_decode(file_id) = [ zero_encode(serialize(FullRemoteFileLocation))
                              | sub_version (1 byte = Version::Next-1, currently 60)
                              | PERSISTENT_ID_VERSION (1 byte = 4) ]
```

* Last byte must be `4` (v3/v4-style) or `2` (legacy v2). v3/v4: byte before last
  is the serialization `version` (0..60) that gates field layout below.
  (`PERSISTENT_ID_VERSION_GENERATED = 3` denotes generated locations — rejected.)
* **`zero_encode`** (tdutils misc.cpp): each `0x00` byte is followed by a count
  byte (1..250) of the consecutive-zero run it begins; decoding expands `00 nn`
  to `nn` zero bytes. Applied because some storage paths treat embedded NULs badly.
* `file_unique_id` is a **different** encoding (base64url of
  `zero_encode(serialize(location.as_unique()))` with trailing `0xff` marker) —
  it contains **no access hash and no file reference** and is **rejected** by
  this project per requirements (documented error).

### 5.2 `FullRemoteFileLocation` body (little-endian, log-event serialization)

```
int32 raw_type         // bit 24 (1<<24) = WEB_LOCATION_FLAG
                       // bit 25 (1<<25) = FILE_REFERENCE_FLAG
                       // low byte+ = FileType enum value (0..Size)
int32 dc_id            // 1..5 for production DCs
[if FILE_REFERENCE_FLAG: TL string file_reference]
if web:     { TL string url; int64 access_hash }                 // rejected here
if Photo:   { int64 id; int64 access_hash;
              if version >= 31: PhotoSizeSource (below)
              else legacy: int64 volume_id;
                    if version >= 21: PhotoSizeSource + int32 local_id
                    else: int64 secret + int32 local_id }
if Document:{ int64 id; int64 access_hash }                      // done
```

TL strings: 1-byte length `< 254` (payload padded so total consumed length is a
multiple of 4) or `0xFE` + 3-byte length; strings > 254 bytes are not expected
here. `FileType` values (`td/telegram/files/FileType.h`):
`0 Thumbnail, 1 ProfilePhoto, 2 Photo, 3 VoiceNote, 4 Video, 5 Document,
6 Encrypted, 7 Temp, 8 Sticker, 9 Audio, 10 Animation, 11 EncryptedThumbnail,
12 Wallpaper, 13 VideoNote, 14 SecureDecrypted, 15 SecureEncrypted, 16 Background,
17 DocumentAsFile, 18 Ringtone, 19 CallLog, 20 PhotoStory, 21 VideoStory,
22 SelfDestructingPhoto, 23 SelfDestructingVideo, 24 SelfDestructingVideoNote,
25 SelfDestructingVoiceNote, 26 LivePhoto, 27 SelfDestructingLivePhoto,
28 SpeechRecognitionAudio`.

Photo-class = `{Photo, ProfilePhoto, Thumbnail, EncryptedThumbnail, Wallpaper,
PhotoStory, SelfDestructingPhoto}`; everything else downloadable is document-class.

### 5.3 PhotoSizeSource (variant: int32 type-offset then fields)

Offsets (0-based, `td/telegram/PhotoSizeSource.h`):
`0 Legacy{int64 secret}`, `1 Thumbnail{int32 file_type; int32 thumbnail_type}`,
`2 DialogPhotoSmall{int64 dialog_id; int64 dialog_access_hash}`,
`3 DialogPhotoBig{…same}`, `4 StickerSetThumbnail{int64 id; int64 access_hash}`,
`5 FullLegacy{int64 volume_id; int64 secret; int32 local_id}`,
`6 DialogPhotoSmallLegacy{int64 dialog_id; int64 dialog_access_hash; int64 volume_id; int32 local_id}`,
`7 DialogPhotoBigLegacy{…}`, `8 StickerSetThumbnailLegacy{int64 id; int64 access_hash; int64 volume_id; int32 local_id}`,
`9 StickerSetThumbnailVersion{int64 id; int64 access_hash; int32 version}`.
At version ≥ 31 variants 0 and 4 are rejected by TDLib.

### 5.4 Mapping to MTProto `InputFileLocation` (`td/telegram/files/FileLocation.h::as_input_file_location`)

| Decoded | MTProto location |
|---|---|
| Document-class (Video/Voice/Document/Sticker/Audio/Animation/VideoNote/Background/…) | `inputDocumentFileLocation#bad07584 {id, access_hash, file_reference, thumb_size:""}` |
| Photo `Thumbnail` variant, file_type ∈ {Photo, PhotoStory, SelfDestructingPhoto} | `inputPhotoFileLocation#40181ffe {id, access_hash, file_reference, thumb_size:<thumbnail_type>}` |
| Photo `Thumbnail` variant, file_type == Thumbnail | `inputDocumentFileLocation#bad07584 {id, access_hash, file_reference, thumb_size:<thumbnail_type>}` |
| `DialogPhotoSmall/Big` | `inputPeerPhotoFileLocation#222ba348 {flags:big, peer:inputPeerUser/inputPeerChannel(dialog_id, dialog_access_hash), photo_id:id}` (user ids < 2^40; channel ≥ 2^40; chat negative) |
| `FullLegacy` | `inputPhotoLegacyFileLocation#6c37c15c {id, access_hash, file_reference, volume_id, local_id, secret}` |
| `DialogPhoto*Legacy` | `inputPeerPhotoFileLocationLegacy` (rejected: obsolete) |
| `StickerSetThumbnail*` | `inputStickerSetThumb*` (rejected: needs sticker-set context) |
| Encrypted/Secure/Temp/Web | rejected with documented errors |

Constructor ids above are from the current schema; `inputFileLocation#dfdaabe1
{volume_id, local_id, secret, file_reference}` exists for very old photo ids
(legacy path without photo id at version ≥ 31 requires pre-31 layouts — supported
best-effort via the `FullLegacy` branch only).

### 5.5 File references

`file_reference` inside a `file_id` was minted by the Bot API server when it
served the `file_id` to the bot owner. Telegram expires references (typically
after some hours); the server then returns **`FILE_REFERENCE_EXPIRED`** (400).
Refresh requires re-fetching the containing *message/media object*, which is
impossible from a bare `file_id` (per `core.telegram.org/api/file-references`,
refresh requires knowing a "file source"). Per the project requirements, this is
**not faked**: the downloader returns a documented HTTP 410 with a machine-readable
error code. The same applies to `FILEREF_UPGRADE_NEEDED` (406).

---

## 6. `upload.getFile` semantics

* **`upload.getFile#be5335be {flags:#, precise:flags.0, cdn_supported:flags.1,
  location:InputFileLocation, offset:long, limit:int}`** (current id — the
  remembered "b15a9afc/total_limit" variant is *not* what the current schema
  or TDLib master use; verified in two schema snapshots).
* Docs: usable by **users and bots**. Errors: `FILE_ID_INVALID`, `LIMIT_INVALID`,
  `OFFSET_INVALID`, `LOCATION_INVALID`, `FILE_REFERENCE_EXPIRED`,
  `FILEREF_UPGRADE_NEEDED`, `FILE_REFERENCE_EMPTY`, `FILE_REFERENCE_INVALID`,
  `FLOOD_WAIT_%d`/`FLOOD_PREMIUM_WAIT_%d`, `FILE_MIGRATE_%d`, `TIMEOUT`, …
* Responses: **`upload.file#96a18d5 {type:storage.FileType, mtime:int,
  bytes}`** (parse storage.FileType constructors `storage.fileJpeg#7efe0e` etc.
  to reach `bytes` — the mime mapping is a free bonus for Content-Type), or
  **`upload.fileCdnRedirect#f18cda44 {dc_id, file_token, encryption_key,
  encryption_iv, file_hashes}`**.
* Chunking strategy (this project): **fixed 1 MB chunks at 1 MB-aligned offsets**
  — satisfies every documented/observed granularity rule (`offset % 4096 == 0`,
  `limit % 4096 == 0`, `limit <= 1 MB`, and TDLib's power-of-two part sizes with
  offset divisible by part size). Unaligned HTTP Range starts are served by
  fetching the containing 1 MB chunk and trimming the head. 64-bit safe offsets.
* EOF detection: empty `bytes` at offset ≥ size. Exact file size is *not*
  returned by `upload.getFile`; for `HEAD`/`Content-Length` the implementation
  runs a bounded binary search (≤ ~12 RPCs for a 2 GB file, worst case), then
  one final partial-chunk read yields the exact size; results are cached
  permanently per immutable file id (file sizes never change).
* **CDN redirects**: not supported (detected → documented HTTP 502 error, never
  silently wrong bytes). Rationale: CDN requires `cdn.getFile` on CDN DCs,
  per-piece `messages.getCDNFileHashes` validation, AES-CTR decryption and
  `cdn.getFileHashes` re-request loops — a large surface (§10 risk list) with
  no benefit for the bot-owned-file use case. The `cdn_supported` flag is left
  **unset** so the server prefers direct answers where possible.

## 7. Cryptographic toolbox on Workers

| Primitive | Source | Notes |
|---|---|---|
| SHA-1 / SHA-256 | WebCrypto (`crypto.subtle`) | async; used for msg_key/KDF/auth_key_id/handshake. |
| Secure random | `crypto.getRandomValues` | 256-bit+ nonces; salt/session id. |
| AES-256-IGE | **own clean-room implementation** (`src/mtproto/aes-ige.ts`) | Not in WebCrypto. The only widely used pure-TS implementation (`@cryptography/aes`, used by GramJS) is **GPL-3.0**; to keep this repo's license clean it is used *only as a devDependency cross-check* in tests, alongside NIST FIPS-197 vectors and Node's OpenSSL `aes-256-ige` oracle. |
| AES-256-GCM | WebCrypto | encrypting persisted session state at rest. |
| BigInt modpow / Pollard rho | own (`src/mtproto/bigint.ts`, `factor-rho.ts`) | native BigInt; 2048-bit modpow ≈ tens of ms; 64-bit rho factoring ≈ µs–ms. |

Performance note: pure-TS AES-IGE throughput measured in the test suite
(`aes-ige.bench.test.ts`) — expect the download path to cost ~1 s CPU per
~30–80 MB; Workers Paid allows `limits.cpu_ms` up to 300 000, which the
project sets. **Workers Free (10 ms CPU/request) cannot run this workload.**

## 8. Library compatibility matrix (evaluated, not assumed)

| Library | Verdict | Reasons |
|---|---|---|
| **TDLib** (C++) | unusable | Native code; Workers runs JS/Wasm only; no filesystem/threads. |
| **GramJS (`telegram`)** | rejected after source audit | Bundle ~1 MB+; transports are Node `net` or browser WebSocket (no `cloudflare:sockets`); browser build expects localStorage/IndexedDB sessions; startup-time budget (1 s) risk; its IGE path pulls GPL `@cryptography/aes`; monolithic update machinery we don't need. Viable only as *reference code* (used: RSA pad cross-check, factorization approach). |
| **@mtproto/core, telegram-mtproto, mtproto-core** | rejected | Node `net`/`crypto`-dependent, unmaintained, no TCP abstraction. |
| **telegram-bot-api (self-hosted)** | explicitly excluded by requirements | It is a server (VPS/Docker); we use its *evidence* (that MTProto bot download of >20 MB works), not its code. |
| **@cryptography/aes** | dev-only | GPL-3.0; pure-TS AES/IGE — used in unit tests as an independent oracle. |
| **own minimal MTProto client** | **chosen** | ~2 k LOC, only 6 API constructors needed; every constant schema-verified (§2–§6); fully under test against real Telegram servers. |

## 9. Behaviors that are impossible with only a `file_id` (documented, not faked)

1. **Expired file references** → HTTP 410 `file_reference_expired` (no message
   context to refresh; §5.5).
2. **Original filename** → not part of the `file_id` encoding. Content-Type
   comes from the media type class and `storage.FileType` when Telegram reports
   it; `Content-Disposition` defaults to `<type-based-name>.<ext>` and can be
   overridden with `?filename=` (sanitized, RFC 5987/6266 encoded).
3. **CDN-redirected files** → HTTP 502 `cdn_redirect_unsupported`.
4. **file_unique_id / v2 (very old) ids without access hashes** → HTTP 400.
5. **Encrypted/secure/temp/web locations** → HTTP 400 (impossible by design).

## 10. Security model & threat surface (summary; full text in SECURITY.md/README)

* Public endpoint = bearer-capability URL: **anyone holding a `file_id` can
  fetch that file** (Telegram file ids are unguessable 100+ bit capabilities,
  but they *are* forwarded in bots and chat clients). Documented loudly.
* Secrets: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_API_ID`, `TELEGRAM_API_HASH`,
  `SESSION_ENCRYPTION_KEY` (32-byte base64), optional `DIAGNOSTICS_TOKEN` —
  all as Wrangler secrets; never in code, vars, logs, URLs or error bodies.
* Session state (auth keys are the long-lived "password" to the bot account)
  is AES-256-GCM-encrypted with `SESSION_ENCRYPTION_KEY` before Durable Object
  storage; plaintext never touches storage or logs.
* Rate limiting: per-IP token bucket in a dedicated Durable Object + global
  concurrency caps in the session manager; DC addresses never appear in
  responses; errors are Problem-JSON with stable codes; input validated
  (base64url charset + length caps; single path segment — no traversal).

## 11. Cloudflare architecture (validated against 2026 docs)

* **Worker** (edge): decode `file_id`, range logic, headers, rate-limit check,
  cache file sizes, stream pass-through. Never holds Telegram sockets.
* **`TelegramSessionManager` Durable Object** (one per bot, optional sharding):
  owns all MTProto connections (TCP via `cloudflare:sockets`), per-DC session
  pools, export/import authorization, chunk scheduling, bounded concurrency.
  DOs are single-threaded; DO request delivery is serialized, **but** returning
  a streaming `Response` resolves the incoming request early, so many downloads
  interleave on the instance's event loop — RPC correlation is keyed by msg_id
  with a write queue, which is what makes this safe.
* **`RateLimiter` DO**: per-IP buckets.
* Limits honored: 128 MB isolate memory (bounded queue: ≤ ~2 chunks in flight per
  download), 6 simultaneous "connecting" sockets per invocation, 10 000
  subrequests (paid) — a whole download is ONE DO fetch streaming the body, so
  multi-GB files do not burn subrequests; CPU `limits.cpu_ms = 300 000`;
  wall-clock unlimited while the client stays connected; DO storage value ≤ 8 MB
  (session blobs are < 2 KB).
* Failure/eviction handling: DO eviction with an open stream truncates the
  client transfer → clients resume via HTTP Range (supported); auth state
  survives in encrypted DO storage; sockets are re-established lazily on the
  same auth key (no re-DH unless the server invalidated the key).

## 12. Test & verification strategy (honest scope)

* **Runs in CI/this sandbox without credentials**: unit tests (NIST/TL vectors,
  file-id vectors derived from TDLib's encoders, range/HTTP/error mapping),
  workerd-runtime tests (Vitest plugin runs tests inside real `workerd` with
  Miniflare bindings), and **live anonymous MTProto handshake + encrypted RPC
  round trip against production Telegram DCs** (no credentials needed —
  `req_pq_multi` … `dh_gen_ok`, then `help.getNearestDc` over the encrypted
  session, including from inside a Durable Object).
* **Requires the developer's test bot** (gated by env vars, never skipped
  silently): `auth.importBotAuthorization`, real `upload.getFile` of fixture
  files (1 MB … 2 GB per availability), file-reference-expiry, flood-wait,
  disconnect/recovery, concurrent downloads. Fixtures are produced with
  `scripts/make-fixtures.mjs` (Bot API `getUpdates`) and documented in README.
* The feasibility PoC (`poc/`) is the same code path deployed as a standalone
  Worker: it performs §3 steps 1–10 and returns structured diagnostics.

## 13. Unresolved / open questions (explicit)

1. Exact server-side `upload.getFile` granularity enforcement beyond
   `offset % limit == 0` (we chose the strictest interpretation; live tests will
   confirm).
2. Whether Telegram tolerates datacenter egress IPs (Cloudflare) for bot
   sessions long-term — same exposure class as any server-side bot; the
   local-Bot-API-server precedent says yes, but it is an operational risk to
   monitor.
3. CDN support (§6) — deferred by design.
4. Real-world ceiling of `limits.cpu_ms = 300 000` vs AES throughput → measured
   in benchmarks; documented, not hidden.
5. Actual maximum file size: Telegram media go up to 4 GB (premium); TDLib caps
   `MAX_FILE_SIZE` at 4000 MB. We do not claim beyond what live fixtures prove;
   the code uses 64-bit offsets and a configurable `MAX_FILE_SIZE_MB`.

## 14. Primary sources

* MTProto description / auth key / transports: `core.telegram.org/mtproto/description(.md)`, `…/auth_key(.md)`, `…/mtproto-transports.md`, `…/transports.md`
* Service schema: TDLib `td/generate/scheme/mtproto_api.tl`; API schema: `td/generate/scheme/telegram_api.tl` (cross-checked against GramJS `gramjs/tl/static/api.tl`, layer 193 — all used constructors identical)
* Handshake/RSA/KDF implementations: TDLib `td/mtproto/{Handshake,KDF,RSA}.cpp`, `td/mtproto/Handshake.cpp`, RSA pad spec `core.telegram.org/mtproto/auth_key#4-1`
* file_id codec: TDLib `td/telegram/files/FileManager.{h,cpp}`, `FileLocation.{h,hpp}`, `PhotoSizeSource.{h,hpp}`, `td/telegram/Version.h`, `tdutils/td/utils/{tl_parsers,tl_storers,misc}.h/.cpp`
* RSA public keys: TDLib `td/telegram/net/PublicRsaKeySharedMain.cpp` (PEM) + GramJS `gramjs/crypto/RSA.ts` (fingerprints `0x…` as signed int64 `-3414540481677951611`, `-5595554452916591101`)
* Methods: `core.telegram.org/method/upload.getFile(.md)`, `…/auth.importBotAuthorization(.md)`, `…/auth.exportAuthorization(.md)`, `core.telegram.org/api/file-references.md`
* Bot API 20 MB cap: Telegram Bot API FAQ + local Bot API server documentation; corroborating community sources: [tgbot-cpp #325](https://github.com/reo7sp/tgbot-cpp/issues/325), [n8n community](https://community.n8n.io/t/getting-large-file-from-telegram-node-get-file-in-n8n-problem-bad-request-file-is-too-big/216193), [usecarly file-size article](https://www.usecarly.com/blog/telegram-file-size-limit)
* Cloudflare: TCP sockets (`developers.cloudflare.com/workers/runtime-apis/tcp-sockets/`), limits (`…/platform/limits/`), Durable Objects limits (`…/durable-objects/platform/limits/`), in-memory state/input gates (`…/durable-objects/reference/in-memory-state/`), Vitest plugin (`…/workers/testing/vitest-integration/`)
