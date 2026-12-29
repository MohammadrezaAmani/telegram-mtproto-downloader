/**
 * Telegram production DC addresses, from TDLib master
 * (td/telegram/net/ConnectionCreator.cpp, ports {443, 80, 5222}).
 * IPv4 only: Workers outbound sockets do not guarantee IPv6 availability.
 */

export const DC_ADDRESSES: Readonly<Record<number, string>> = {
  1: '149.154.175.50',
  2: '149.154.167.51',
  3: '149.154.175.100',
  4: '149.154.167.91',
  5: '149.154.171.5',
};

export const DC_PORT = 443;

/** Default DC used to begin the handshake / bot login. */
export const ENTRY_DC = 2;

export function dcAddress(dcId: number): { hostname: string; port: number } {
  const hostname = DC_ADDRESSES[dcId];
  if (!hostname) {
    throw new Error(`unknown telegram DC ${dcId}`);
  }
  return { hostname, port: DC_PORT };
}
