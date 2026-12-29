/**
 * AES-256-GCM-encrypted JSON storage for Durable Object state.
 * Authorization keys are long-lived credentials for the bot account — they
 * never touch storage (or logs) in plaintext.
 */

function b64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function unb64(s: string): Uint8Array {
  const raw = atob(s);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

async function importKey(secretB64: string): Promise<CryptoKey> {
  const raw = unb64(secretB64);
  if (raw.length !== 32) {
    throw new Error('SESSION_ENCRYPTION_KEY must be base64 of exactly 32 bytes');
  }
  return crypto.subtle.importKey('raw', raw.buffer as ArrayBuffer, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export class SecureStore {
  private keyPromise: Promise<CryptoKey> | null = null;

  constructor(
    private storage: DurableObjectStorage,
    private secretB64: string,
  ) {}

  private key(): Promise<CryptoKey> {
    if (!this.keyPromise) {
      this.keyPromise = importKey(this.secretB64);
    }
    return this.keyPromise;
  }

  /** Serialize `value` to JSON, encrypt, store under `name`. */
  async put<T>(name: string, value: T): Promise<void> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(JSON.stringify(value));
    const key = await this.key();
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
      key,
      plaintext.buffer as ArrayBuffer,
    );
    await this.storage.put(name, { iv: b64(iv), ct: b64(new Uint8Array(ct)) });
  }

  /** Read, decrypt and parse; null when absent or tampered. */
  async get<T>(name: string): Promise<T | null> {
    const rec = (await this.storage.get<{ iv: string; ct: string }>(name)) ?? null;
    if (!rec) return null;
    try {
      const key = await this.key();
      const pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(rec.iv).buffer as ArrayBuffer },
        key,
        unb64(rec.ct).buffer as ArrayBuffer,
      );
      return JSON.parse(new TextDecoder().decode(pt)) as T;
    } catch {
      // Wrong key or corrupted record — treat as absent (the session will be
      // re-established from scratch).
      return null;
    }
  }

  async delete(name: string): Promise<void> {
    await this.storage.delete(name);
  }
}
