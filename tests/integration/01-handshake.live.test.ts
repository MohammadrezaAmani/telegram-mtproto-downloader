/**
 * LIVE feasibility gate (no credentials required):
 *
 *   1. Real raw TCP to a production Telegram DC (`cloudflare:sockets` inside
 *      the real workerd runtime via the Vitest plugin).
 *   2. Full anonymous DH handshake (req_pq_multi → dh_gen_ok).
 *   3. Encrypted MTProto 2.0 session + RPC round trip (invokeWithLayer +
 *      initConnection + help.getNearestDc).
 *   4. Ping keepalive round trip.
 *
 * These tests hit Telegram's production DC2 (149.154.167.51:443) and are the
 * project's mandatory proof that the MTProto stack is wire-correct. They are
 * never mocked. If they fail, nothing else ships (see RESEARCH.md §1).
 */
import { describe, expect, test } from 'vitest';
import { performHandshake } from '../../src/mtproto/handshake';
import { MtprotoConnection } from '../../src/mtproto/connection';
import { A } from '../../src/mtproto/schema';
import { TlWriter, TlReader } from '../../src/mtproto/tl';
import { withInitLayer } from '../../src/telegram/wire';
import { toHex } from '../../src/util/bytes';

const DC = 2;

function randomSessionId(): bigint {
  let sessionId = 0n;
  for (const b of crypto.getRandomValues(new Uint8Array(8))) {
    sessionId = (sessionId << 8n) | BigInt(b);
  }
  return sessionId;
}

async function openSession() {
  const hs = await performHandshake(DC);
  const conn = await MtprotoConnection.open(
    DC,
    {
      authKey: hs.authKey,
      authKeyId: hs.authKeyId,
      serverSalt: hs.serverSalt,
      sessionId: randomSessionId(),
      timeOffset: hs.timeOffset,
      contentCount: 0,
      lastMsgId: 0n,
    },
  );
  return { hs, conn };
}

describe('live MTProto against production Telegram', () => {
  test(
    'DH handshake produces a valid authorization key',
    { timeout: 60_000 },
    async () => {
      const hs = await performHandshake(DC);
      expect(hs.authKey.length).toBe(256);
      expect(hs.authKey.some((b) => b !== 0)).toBe(true);
      expect(hs.authKeyId).not.toBe(0n);
      expect(Math.abs(hs.timeOffset)).toBeLessThan(60);
    },
  );

  test(
    'encrypted session: RPC round trip with help.getNearestDc',
    { timeout: 60_000 },
    async () => {
      const { conn } = await openSession();
      try {
        const q = new TlWriter();
        q.id(A.help_getNearestDc);
        const body = withInitLayer(
          { apiId: 1, deviceModel: 'test', systemVersion: 'workerd', appVersion: '1.0.0', langCode: 'en' },
          q.finish(),
        );
        const result = await conn.sendRpc(body, 20_000);
        const r = new TlReader(result);
        const ctor = r.uint32();
        expect(ctor).toBe(0x8e1a1775); // nearestDc#8e1a1775
        const country = r.string();
        const thisDc = r.int32();
        const nearestDc = r.int32();
        expect(typeof country).toBe('string');
        expect(country.length).toBeGreaterThan(0);
        expect(thisDc).toBeGreaterThanOrEqual(1);
        expect(thisDc).toBeLessThanOrEqual(5);
        expect(nearestDc).toBeGreaterThanOrEqual(1);
        void toHex;
      } finally {
        conn.close();
      }
    },
  );

  test(
    'ping keepalive round trip',
    { timeout: 60_000 },
    async () => {
      const { conn } = await openSession();
      try {
        await conn.ping(15_000);
      } finally {
        conn.close();
      }
    },
  );
});
