/**
 * API-call wire builders: every RPC must be wrapped in
 * `invokeWithLayer{ initConnection{ ... , query } }` (the live feasibility test
 * verified that bare method ids are rejected with 400 CONNECTION_NOT_INITED).
 */
import { TlWriter } from '../mtproto/tl';
import { A, MTPROTO_LAYER } from '../mtproto/schema';

export interface InitConnectionIdentity {
  apiId: number;
  deviceModel: string;
  systemVersion: string;
  appVersion: string;
  langCode: string;
}

export const WORKER_IDENTITY: InitConnectionIdentity = {
  apiId: 0, // filled per-call from env
  deviceModel: 'mtproto-downloader',
  systemVersion: 'cloudflare-workers',
  appVersion: '1.0.0',
  langCode: 'en',
};

/** Build invokeWithLayer(initConnection(identity, query)). */
export function withInitLayer(identity: InitConnectionIdentity, query: Uint8Array): Uint8Array {
  const w = new TlWriter();
  w.id(A.invokeWithLayer);
  w.int32(MTPROTO_LAYER);
  w.id(A.initConnection);
  w.int32(0); // flags (no proxy, no params)
  w.int32(identity.apiId);
  w.string(identity.deviceModel);
  w.string(identity.systemVersion);
  w.string(identity.appVersion);
  w.string(identity.langCode); // system_lang_code
  w.string(''); // lang_pack
  w.string(identity.langCode); // lang_code
  w.raw(query);
  return w.finish();
}
