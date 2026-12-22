/**
 * Discovery of a Mirth engine that is not registered yet (M8g): what its certificate, server
 * id and version are, given only its address and a login.
 *
 * Trust on first contact (design note M8f, section 6): the first TLS connection is made
 * without a pin and only reads the certificate the server presents; nothing is written to
 * it. Every request after that goes through the pinned client with that fingerprint, so the
 * login is only ever sent to the server whose certificate was read.
 *
 * M23: a login may be sealed for one certificate. The caller passes it as
 * `expectedFingerprint`; the certificate read on first contact is compared with it before
 * the login is sent, and another certificate ends the discovery as `cert_mismatch` with one
 * TLS contact made and nothing written. The address lock is the caller's (the gateway
 * compares the sealed address with the command's before it calls this, so that no
 * connection and no name lookup happens); `address_mismatch` is in the list for it.
 *
 * The answer is three values and the family evidence (M22 O1). A failure is one of seven
 * fixed codes. Nothing else the server said is returned, put in an error or logged, and
 * neither is the login.
 */
import tls from 'node:tls';
import { MirthClient, parseTarget } from './client';
import { engineFamilyFromConnectors } from './engine-family';
import type { EngineFamilyEvidence } from './engine-family';
import { PinMismatchError, normalizeFingerprint } from './pin';
import { RuntimeAllowList } from './runtime-allowlist';

export const DISCOVER_FAILURES = [
  'unreachable',
  'tls_failed',
  'not_mirth',
  'login_refused',
  'timeout',
  /** M23: the login was sealed for another address. No connection was opened. */
  'address_mismatch',
  /** M23: not the certificate the login was sealed for. The login was not sent. */
  'cert_mismatch',
] as const;
export type DiscoverFailure = (typeof DISCOVER_FAILURES)[number];

/** Carries a fixed code and, when the certificate was read before the failure, its SHA-256. */
export class DiscoverError extends Error {
  constructor(
    readonly code: DiscoverFailure,
    readonly fingerprint?: string,
  ) {
    super(`discovery failed: ${code}`);
    this.name = 'DiscoverError';
  }
}

export interface DiscoverOptions {
  /** `https://host:port` */
  baseUrl: string;
  credentials: { username: string; password: string };
  /**
   * M23: the only certificate (SHA-256, colon-separated hex in either case) the login may
   * be sent to. When it is given and the server presents another one, or this text is not
   * a fingerprint at all, the discovery fails as `cert_mismatch` before the login is sent.
   */
  expectedFingerprint?: string;
  /** The cap on the whole discovery. Default 60 s. */
  timeoutMs?: number;
  /** The cap on one connection or request. Default 15 s, never more than `timeoutMs`. */
  stepTimeoutMs?: number;
}

export interface DiscoveredEngine {
  /** SHA-256 of the certificate the engine presented: upper-case hex pairs with colons. */
  fingerprint: string;
  serverId: string;
  version: string;
  /** M22 O1: the family the engine's own connectors point to (engine-family.ts). */
  family: EngineFamilyEvidence;
}

const FINGERPRINT = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;
const SERVER_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const VERSION = /^[A-Za-z0-9._+-]{1,64}$/;
/** What a Mirth login answers, accepted or refused. */
const LOGIN_STATUS = 'com.mirth.connect.model.LoginStatus';
/** The host does not answer on that address and port at all. */
const UNREACHABLE = new Set([
  'ECONNREFUSED',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EHOSTDOWN',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EADDRNOTAVAIL',
  'EINVAL',
]);

/**
 * Connects over TLS without a pin, reads the SHA-256 of the certificate the server presents
 * and closes. Writes nothing to the socket.
 */
export function readPeerFingerprint(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let settled = false;
    const socket = tls.connect({
      host,
      port,
      minVersion: 'TLSv1.2',
      // Nothing is sent on this connection: it only reads the certificate, which becomes
      // the pin of every request that follows.
      rejectUnauthorized: false,
    });
    const finish = (error: DiscoverError | undefined, fingerprint?: string): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (error !== undefined || fingerprint === undefined) {
        reject(error ?? new DiscoverError('tls_failed'));
      } else resolve(fingerprint);
    };
    socket.setTimeout(timeoutMs, () => finish(new DiscoverError('timeout')));
    socket.on('error', (error: NodeJS.ErrnoException) => {
      const code = error.code ?? '';
      if (code === 'ETIMEDOUT') finish(new DiscoverError('timeout'));
      else finish(new DiscoverError(UNREACHABLE.has(code) ? 'unreachable' : 'tls_failed'));
    });
    socket.once('secureConnect', () => {
      const actual = socket.getPeerX509Certificate()?.fingerprint256.toUpperCase();
      if (actual === undefined || !FINGERPRINT.test(actual)) {
        finish(new DiscoverError('tls_failed'));
      } else finish(undefined, actual);
    });
  });
}

/** True when the body is the JSON a Mirth login answers with. */
function isLoginStatus(body: string): boolean {
  try {
    const value: unknown = JSON.parse(body);
    return typeof value === 'object' && value !== null && LOGIN_STATUS in value;
  } catch {
    return false;
  }
}

/** A failure of a pinned request, as a fixed code. The message is read for its code only. */
function requestFailure(error: unknown, fingerprint: string): DiscoverError {
  if (error instanceof DiscoverError) return error;
  if (error instanceof PinMismatchError) return new DiscoverError('tls_failed', fingerprint);
  const text = error instanceof Error ? error.message : '';
  if (/timed out|timeout|ETIMEDOUT/.test(text)) return new DiscoverError('timeout', fingerprint);
  // The certificate was read a moment ago, so the host is there: a connection that fails
  // now is the host going away; a request that fails on it is not a Mirth answering.
  if (text.startsWith('TLS connection failed')) {
    const code = /\(([A-Z_0-9]+)\)/.exec(text)?.[1] ?? '';
    return new DiscoverError(UNREACHABLE.has(code) ? 'unreachable' : 'tls_failed', fingerprint);
  }
  return new DiscoverError('not_mirth', fingerprint);
}

/**
 * M22 O1: the family evidence, one GET on the read allow-list. A failed or unreadable answer
 * is `unclear`, never a failed discovery; only a certificate that changed since the first
 * contact fails it (the pin no longer matches).
 */
async function familyOf(client: MirthClient): Promise<EngineFamilyEvidence> {
  try {
    const answer = await client.request({ method: 'GET', path: '/api/extensions/connectors' });
    return answer.status === 200 ? engineFamilyFromConnectors(answer.body) : 'unclear';
  } catch (error) {
    if (error instanceof PinMismatchError) throw error;
    return 'unclear';
  }
}

/** True when `expected` is a SHA-256 fingerprint and the same one as `actual`. */
function sameFingerprint(expected: string, actual: string): boolean {
  try {
    return normalizeFingerprint(expected) === normalizeFingerprint(actual);
  } catch {
    // A lock that cannot be read is never treated as no lock.
    return false;
  }
}

async function discover(options: DiscoverOptions, stepMs: number): Promise<DiscoveredEngine> {
  let target: { host: string; port: number };
  try {
    target = parseTarget(options.baseUrl);
  } catch {
    throw new DiscoverError('unreachable');
  }
  // 1. The certificate, with nothing sent.
  const fingerprint = await readPeerFingerprint(target.host, target.port, stepMs);
  // M23: a login sealed for one certificate goes to no other. Nothing has been sent yet.
  if (
    options.expectedFingerprint !== undefined &&
    !sameFingerprint(options.expectedFingerprint, fingerprint)
  ) {
    throw new DiscoverError('cert_mismatch', fingerprint);
  }
  // 2. Everything else pinned to it, through the same allow-list as the running gateway.
  const client = new MirthClient({
    target: options.baseUrl,
    fingerprint,
    allowList: new RuntimeAllowList(),
    timeoutMs: stepMs,
  });
  try {
    const login = await client.login(options.credentials.username, options.credentials.password);
    if (login.status !== 200 || !client.hasSession) {
      // A Mirth says so in its own JSON, whatever the status; anything else is not one.
      throw new DiscoverError(
        isLoginStatus(login.body) ? 'login_refused' : 'not_mirth',
        fingerprint,
      );
    }
    if (!isLoginStatus(login.body)) throw new DiscoverError('not_mirth', fingerprint);
    try {
      const id = await client.request({ method: 'GET', path: '/api/server/id' });
      const version = await client.request({ method: 'GET', path: '/api/server/version' });
      const serverId = id.body.trim();
      const serverVersion = version.body.trim();
      if (
        id.status !== 200 ||
        version.status !== 200 ||
        !SERVER_ID.test(serverId) ||
        !VERSION.test(serverVersion)
      ) {
        throw new DiscoverError('not_mirth', fingerprint);
      }
      return { fingerprint, serverId, version: serverVersion, family: await familyOf(client) };
    } finally {
      // The session is never kept: the gateway logs in again once the engine is in its config.
      await client.logout().catch(() => undefined);
    }
  } catch (error) {
    throw requestFailure(error, fingerprint);
  }
}

/**
 * Reads the certificate of the server at `baseUrl`, logs in pinned to it, reads the server
 * id and the version, and logs out. Throws DiscoverError with one of the fixed codes.
 */
export async function discoverEngine(options: DiscoverOptions): Promise<DiscoveredEngine> {
  const capMs = Math.max(1, options.timeoutMs ?? 60_000);
  const stepMs = Math.min(capMs, Math.max(1, options.stepTimeoutMs ?? 15_000));
  let timer: NodeJS.Timeout | undefined;
  const cap = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new DiscoverError('timeout')), capMs);
  });
  const work = discover(options, stepMs);
  // Past the cap the work is left to end on its own step timeouts; its outcome is dropped.
  work.catch(() => undefined);
  try {
    return await Promise.race([work, cap]);
  } finally {
    clearTimeout(timer);
  }
}
