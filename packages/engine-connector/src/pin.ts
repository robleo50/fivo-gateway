import tls from 'node:tls';
import type { TLSSocket } from 'node:tls';

/** Thrown when the server certificate is not the pinned one. Nothing has been sent at that point. */
export class PinMismatchError extends Error {
  constructor(
    readonly expected: string,
    readonly actual: string | undefined,
  ) {
    super(
      `certificate pin mismatch: expected SHA-256 ${expected}, server presented ${actual ?? 'no certificate'}; connection refused before anything was sent`,
    );
    this.name = 'PinMismatchError';
  }
}

const FINGERPRINT = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;

/** Returns the fingerprint in upper case, or throws if it is not 32 colon-separated hex bytes. */
export function normalizeFingerprint(input: string): string {
  const value = input.trim().toUpperCase();
  if (!FINGERPRINT.test(value)) {
    throw new Error('fingerprint must be a SHA-256 fingerprint: 32 hex bytes separated by colons');
  }
  return value;
}

export interface PinnedConnectOptions {
  host: string;
  port: number;
  fingerprint: string;
  timeoutMs: number;
}

/**
 * Opens a TLS connection and hands the socket out only if the server certificate's SHA-256
 * fingerprint equals the pin.
 *
 * A Mirth engine normally has a self-signed certificate, so chain verification cannot pass
 * and is replaced here, in the same handshake, by the stricter pin check: the socket is
 * destroyed on any mismatch and no caller ever sees it. This function writes nothing to the
 * socket, so no request, credential or cookie can leave before the pin has matched.
 */
export function connectPinned(options: PinnedConnectOptions): Promise<TLSSocket> {
  const expected = normalizeFingerprint(options.fingerprint);
  return new Promise<TLSSocket>((resolve, reject) => {
    let settled = false;
    const socket = tls.connect({
      host: options.host,
      port: options.port,
      minVersion: 'TLSv1.2',
      // Not a bare opt-out: the pin check below runs before the socket is released.
      rejectUnauthorized: false,
    });
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(error);
    };
    socket.setTimeout(options.timeoutMs, () => fail(new Error('TLS connection timed out')));
    socket.on('error', (error: NodeJS.ErrnoException) =>
      fail(new Error(`TLS connection failed (${error.code ?? 'error'})`)),
    );
    socket.once('secureConnect', () => {
      const actual = socket.getPeerX509Certificate()?.fingerprint256.toUpperCase();
      if (actual === undefined || actual !== expected) {
        fail(new PinMismatchError(expected, actual));
        return;
      }
      if (settled) return;
      settled = true;
      socket.setTimeout(0);
      resolve(socket);
    });
  });
}
