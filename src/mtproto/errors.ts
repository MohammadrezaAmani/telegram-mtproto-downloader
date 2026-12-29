/**
 * Telegram RPC error taxonomy for the subset we handle explicitly.
 * Every migration/flood/reference error maps to a typed exception; anything
 * else surfaces as a generic RpcError with the original code and message.
 */

export class RpcError extends Error {
  constructor(
    public readonly code: number,
    public readonly telegramMessage: string,
  ) {
    super(`telegram rpc error ${code}: ${telegramMessage}`);
    this.name = 'RpcError';
  }
}

export class MigrateError extends RpcError {
  constructor(
    public readonly kind: 'USER_MIGRATE' | 'FILE_MIGRATE' | 'PHONE_MIGRATE' | 'NETWORK_MIGRATE',
    public readonly targetDc: number,
  ) {
    super(303, `${kind}_${targetDc}`);
    this.name = 'MigrateError';
  }
}

export class FloodWaitError extends RpcError {
  constructor(
    public readonly waitSeconds: number,
    message: string,
  ) {
    super(420, message);
    this.name = 'FloodWaitError';
  }
}

export class FileReferenceError extends RpcError {
  constructor(message: string) {
    super(400, message);
    this.name = 'FileReferenceError';
  }
}

/**
 * Parse an rpc_error message like "FILE_MIGRATE_4" or "FLOOD_WAIT_17" into
 * a typed error, or return a plain RpcError.
 */
export function parseRpcError(code: number, message: string): RpcError {
  const migrate = message.match(/^(USER|FILE|PHONE|NETWORK)_MIGRATE_(\d+)$/);
  if (migrate) {
    const kind = migrate[1] as 'USER' | 'FILE' | 'PHONE' | 'NETWORK';
    return new MigrateError(`${kind}_MIGRATE` as MigrateError['kind'], Number(migrate[2]));
  }
  const flood = message.match(/^FLOOD(?:_PREMIUM)?_WAIT_(\d+)$/);
  if (flood) {
    return new FloodWaitError(Number(flood[1]), message);
  }
  if (
    message === 'FILE_REFERENCE_EXPIRED' ||
    message === 'FILE_REFERENCE_INVALID' ||
    message === 'FILE_REFERENCE_EMPTY' ||
    message === 'FILEREF_UPGRADE_NEEDED'
  ) {
    return new FileReferenceError(message);
  }
  return new RpcError(code, message);
}

/** True when the error means "retry on the same session shortly". */
export function isTransientRpcError(e: unknown): boolean {
  if (!(e instanceof RpcError)) return false;
  // 500 TIMEOUT, -404 (handshake restart), 420 non-flood races are rare;
  // only a small set is retried automatically.
  return e.telegramMessage.toUpperCase() === 'TIMEOUT' && e.code === 500;
}
