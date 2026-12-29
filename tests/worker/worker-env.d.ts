/**
 * Ambient type augmentations for test-only environment members: secrets are
 * never part of wrangler-generated types (they are runtime-only), and the
 * credentialed tests read fixture file ids from .dev.vars.
 */
declare namespace Cloudflare {
  interface Env {
    TELEGRAM_BOT_TOKEN?: string;
    TELEGRAM_API_ID?: string;
    TELEGRAM_API_HASH?: string;
    SESSION_ENCRYPTION_KEY?: string;
    TELEGRAM_WEBHOOK_SECRET?: string;
    DIAGNOSTICS_TOKEN?: string;
    TEST_FILE_ID_1MB?: string;
    TEST_FILE_ID_20MB?: string;
    TEST_FILE_ID_100MB?: string;
  }
}
