/**
 * Bot authorization: auth.importBotAuthorization (login with a Bot Token),
 * plus export/import authorization for migrating sessions to file DCs.
 * Migrations (USER_MIGRATE_X / FILE_MIGRATE_X) are surfaced as typed errors
 * and handled one level up (session manager).
 */
import { TlWriter, TlReader } from '../mtproto/tl';
import { A } from '../mtproto/schema';
import type { MtprotoConnection } from '../mtproto/connection';
import { withInitLayer, type InitConnectionIdentity } from './wire';

export interface BotCredentials {
  apiId: number;
  apiHash: string;
  botToken: string;
}

/**
 * Log the bot in. Returns the authorized user id (the bot's own id) when the
 * response contains one we can read; a successful constructor match alone is
 * sufficient (the User object is not needed for anything else in this app).
 */
export async function importBotAuthorization(
  conn: MtprotoConnection,
  identity: InitConnectionIdentity,
  creds: BotCredentials,
): Promise<void> {
  const w = new TlWriter();
  w.id(A.auth_importBotAuthorization);
  w.int32(0); // flags (reserved)
  w.int32(creds.apiId);
  w.string(creds.apiHash);
  w.string(creds.botToken);
  const body = withInitLayer(identity, w.finish());
  const result = await conn.sendRpc(body);
  const r = new TlReader(result);
  const ctor = r.uint32();
  if (ctor !== (A.auth_authorization >>> 0)) {
    if (ctor === (A.auth_authorizationSignUpRequired >>> 0)) {
      throw new Error('unexpected authorizationSignUpRequired for a bot token');
    }
    throw new Error(`unexpected auth.importBotAuthorization result 0x${ctor.toString(16)}`);
  }
  // auth.authorization#2ea2c0d4 flags + optional fields + user:User — the bot
  // user object is not parsed (no need); success is the constructor match.
}

/**
 * auth.exportAuthorization on the bot's home DC, for authorizing a session on
 * a file DC.
 */
export async function exportAuthorization(
  conn: MtprotoConnection,
  identity: InitConnectionIdentity,
  dcId: number,
): Promise<{ id: bigint; bytes: Uint8Array }> {
  const w = new TlWriter();
  w.id(A.auth_exportAuthorization);
  w.int32(dcId);
  const result = await conn.sendRpc(withInitLayer(identity, w.finish()));
  const r = new TlReader(result);
  const ctor = r.uint32();
  if (ctor !== (A.auth_exportedAuthorization >>> 0)) {
    throw new Error(`unexpected auth.exportAuthorization result 0x${ctor.toString(16)}`);
  }
  const id = r.int64();
  const bytes = r.bytes().slice();
  return { id, bytes };
}

/** auth.importAuthorization on the target (file) DC. */
export async function importAuthorization(
  conn: MtprotoConnection,
  identity: InitConnectionIdentity,
  exported: { id: bigint; bytes: Uint8Array },
): Promise<void> {
  const w = new TlWriter();
  w.id(A.auth_importAuthorization);
  w.int64(exported.id);
  w.bytes(exported.bytes);
  const result = await conn.sendRpc(withInitLayer(identity, w.finish()));
  const r = new TlReader(result);
  const ctor = r.uint32();
  if (ctor !== (A.auth_authorization >>> 0)) {
    throw new Error(`unexpected auth.importAuthorization result 0x${ctor.toString(16)}`);
  }
}
