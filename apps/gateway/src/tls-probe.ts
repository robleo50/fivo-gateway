/**
 * The TLS handshake probe (M13 CC2, docs/design/m13-compliance-evidence.md, "CC2 encryption
 * per connection (0062)"): once a day per engine, for one channel when its revision
 * changed, and when the compliance watcher asks for a re-run (`gateway.run_tls_probe`, M14
 * CC7): the same full pass over the same targets, at most once an hour per engine whatever
 * is asked. A request carries engine ids only; it can add no target.
 *
 * Targets come only from the inventory this gateway itself read: the engine's own listeners
 * (HTTP, TCP/MLLP and Web Service listeners, on the engine host) and the engine's admin
 * server, and, only while the organization's `probe_partner_endpoints` switch is on, the
 * host and port of outbound HTTP, TCP/MLLP and Web Service senders. No other transport is
 * ever probed.
 *
 * One handshake per target and nothing else: this file never calls `write` on a socket, so
 * no application byte reaches any endpoint and no message can be created anywhere. The
 * socket is destroyed right after `secureConnect`. Only ids, counts and fixed codes are
 * logged: never a host name.
 */
import net from 'node:net';
import tls from 'node:tls';
import { certificateFields } from '@fivo/engine-connector';
import type { CertificateFields } from '@fivo/engine-connector';
import {
  RUN_TLS_PROBE_MIN_INTERVAL_MS,
  TLS_PROBES_MAX,
  TLS_PROBE_CONCURRENCY,
  TLS_PROBE_INTERVAL_MS,
  TLS_PROBE_LISTENER_TRANSPORTS,
  TLS_PROBE_SENDER_TRANSPORTS,
  TLS_PROBE_TIMEOUT_MS,
  TLS_VERSIONS,
  splitTlsProbes,
  tlsProbeHostSchema,
} from '@fivo/protocol';
import type {
  PassCertificate,
  Payload,
  RunTlsProbeResult,
  TlsProbe,
  TlsProbeDirection,
  TlsProbeOutcome,
  TlsVersion,
} from '@fivo/protocol';
import type { Logger } from './log';

export interface Handshake {
  outcome: TlsProbeOutcome;
  tls_version: TlsVersion | null;
  cipher: string | null;
  leaf: CertificateFields | null;
  chain_valid: boolean | null;
  hostname_match: boolean | null;
}
const failed = (outcome: TlsProbeOutcome): Handshake => ({
  outcome,
  tls_version: null,
  cipher: null,
  leaf: null,
  chain_valid: null,
  hostname_match: null,
});

const codeOf = (error: unknown): string => String((error as { code?: unknown }).code ?? '');

function connectOutcome(error: unknown): TlsProbeOutcome {
  const code = codeOf(error);
  if (code === 'ECONNREFUSED') return 'refused';
  if (code === 'ENOTFOUND' || code.startsWith('EAI_')) return 'dns';
  if (code === 'ETIMEDOUT') return 'timeout';
  return 'unreachable';
}

/** What a peer that does not speak TLS makes of a ClientHello, as OpenSSL reports it. */
const PLAIN_ANSWER =
  /WRONG_VERSION_NUMBER|PACKET_LENGTH_TOO_LONG|HTTP_REQUEST|RECORD_LAYER_FAILURE|BAD_RECORD_TYPE|UNKNOWN_PROTOCOL|RECORD_TOO_SMALL/;

function handshakeOutcome(error: unknown): TlsProbeOutcome {
  const code = codeOf(error);
  // A TLS error that is not the reading of a plain answer: the peer speaks TLS (an alert,
  // a protocol this gateway's Node does not carry) and no session came of it.
  if (code.startsWith('ERR_SSL_') && !PLAIN_ANSWER.test(code)) return 'handshake_failed';
  return 'no_tls';
}

/**
 * One TLS handshake to one endpoint. TCP connect within the timeout, then the wait for the
 * ServerHello within the timeout; SNI when the host is a name; no ALPN; the chain is not
 * enforced, so an invalid one is recorded. The oldest protocols and every cipher this Node
 * carries are offered, so an endpoint that only speaks TLS 1.0 is seen as that and not as a
 * failure. Never throws, never writes.
 */
export function probeEndpoint(
  host: string,
  port: number,
  timeoutMs: number = TLS_PROBE_TIMEOUT_MS,
): Promise<Handshake> {
  return new Promise((resolve) => {
    let done = false;
    let connected = false;
    let secure: tls.TLSSocket | undefined;
    let timer: NodeJS.Timeout;
    const raw = net.connect({ host, port });
    const finish = (result: Handshake): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      secure?.destroy();
      raw.destroy();
      resolve(result);
    };
    timer = setTimeout(() => finish(failed('timeout')), timeoutMs);
    raw.on('error', (error) => finish(failed(connected ? 'no_tls' : connectOutcome(error))));
    raw.once('connect', () => {
      connected = true;
      clearTimeout(timer);
      // No ServerHello within the timeout: a plain listener waiting for its own protocol.
      timer = setTimeout(() => finish(failed('no_tls')), timeoutMs);
      try {
        secure = tls.connect({
          socket: raw,
          ...(net.isIP(host) === 0 ? { servername: host.replace(/\.$/, '') } : {}),
          rejectUnauthorized: false,
          minVersion: 'TLSv1',
          ciphers: 'ALL:@SECLEVEL=0',
        });
      } catch {
        return finish(failed('handshake_failed'));
      }
      const socket = secure;
      socket.once('error', (error) => finish(failed(handshakeOutcome(error))));
      socket.once('close', () => finish(failed('no_tls')));
      socket.once('secureConnect', () => {
        const version = socket.getProtocol();
        const cipher = socket.getCipher() as { name?: string; standardName?: string } | undefined;
        const x509 = socket.getPeerX509Certificate();
        const reason = socket.authorized
          ? ''
          : String(
              (socket.authorizationError as unknown as { code?: string } | undefined)?.code ??
                socket.authorizationError ??
                '',
            );
        let nameOk: boolean | null = null;
        try {
          if (x509 !== undefined) {
            nameOk =
              (net.isIP(host) === 0
                ? x509.checkHost(host.replace(/\.$/, ''))
                : x509.checkIP(host)) !== undefined;
          }
        } catch {
          nameOk = null;
        }
        const name = cipher?.standardName ?? cipher?.name ?? '';
        finish({
          outcome: 'ok',
          tls_version: (TLS_VERSIONS as readonly string[]).includes(version ?? '')
            ? (version as TlsVersion)
            : 'TLSv1.2',
          cipher: /^[A-Za-z0-9_-]{1,128}$/.test(name) ? name : null,
          leaf: x509 === undefined ? null : (certificateFields(x509.raw) ?? null),
          // The name is judged apart: a chain that fails only on the name is a valid chain.
          chain_valid: socket.authorized || reason === 'ERR_TLS_CERT_ALTNAME_INVALID',
          hostname_match: nameOk,
        });
      });
    });
  });
}

export interface ProbeTarget {
  channel_id: string | null;
  meta_data_id: number | null;
  direction: TlsProbeDirection;
  host: string;
  port: number;
}

/** What the probe needs of one connector of the inventory. */
export interface ProbeConnector {
  meta_data_id: number;
  transport_name?: unknown;
  enabled?: unknown;
  host?: unknown;
  port?: unknown;
  scheme?: unknown;
}
export interface ProbeChannel {
  channel_id: string;
  enabled: boolean | null;
  connectors: readonly ProbeConnector[];
}

const validHost = (host: unknown): host is string =>
  typeof host === 'string' && tlsProbeHostSchema.safeParse(host).success;
const validPort = (port: unknown): port is number =>
  typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65_535;

/** The engine's own host and admin port, from the base URL of its config. */
export function engineEndpoint(baseUrl: string): { host: string; port: number } | undefined {
  try {
    const url = new URL(baseUrl);
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const port = url.port === '' ? 443 : Number(url.port);
    return validHost(host) && validPort(port) ? { host, port } : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The targets of one channel. A listener is probed on the engine host (its own bind address
 * is not an address to connect to); a sender on its configured host and port. A disabled
 * channel or connector has no open endpoint of its own and is left out, and so is a host
 * that is not a plain name or address (a variable, a URL this gateway could not read).
 */
export function targetsOf(channel: ProbeChannel, engineHost: string): ProbeTarget[] {
  if (channel.enabled === false) return [];
  const targets: ProbeTarget[] = [];
  for (const connector of channel.connectors) {
    if (connector.enabled === false || typeof connector.transport_name !== 'string') continue;
    const at = { channel_id: channel.channel_id, meta_data_id: connector.meta_data_id };
    if (TLS_PROBE_LISTENER_TRANSPORTS.includes(connector.transport_name)) {
      if (validPort(connector.port)) {
        targets.push({ ...at, direction: 'listener', host: engineHost, port: connector.port });
      }
    } else if (TLS_PROBE_SENDER_TRANSPORTS.includes(connector.transport_name)) {
      const port =
        connector.port ??
        (connector.scheme === 'https' ? 443 : connector.scheme === 'http' ? 80 : null);
      if (validHost(connector.host) && validPort(port)) {
        targets.push({ ...at, direction: 'sender', host: connector.host, port });
      }
    }
  }
  return targets;
}

/** Runs `work` over `items`, at most `limit` at once, results in the order of the items. */
export async function pooled<T, R>(
  items: readonly T[],
  limit: number,
  work: (item: T) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const at = next++;
      results[at] = await work(items[at] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, lane));
  return results;
}

export interface TlsProbeDeps {
  send: (payload: Payload<'tls_probes'>) => Promise<boolean>;
  now: () => number;
  log: Logger;
  /** The engine's base URL from the config; undefined when the engine is not configured. */
  baseUrl: (engineId: string) => string | undefined;
  /** The organization's `probe_partner_endpoints` switch, from the signed config. */
  partner: () => boolean;
  /** The gateway's own `tlsProbe` switch. Off: no handshake is made. */
  enabled: () => boolean;
  /** After a pass was made: the certificate pass sends the leaf certificates. */
  onPass?: (engineId: string) => void;
  intervalMs?: number;
  timeoutMs?: number;
  /** At most one requested full pass per engine in this long. */
  requestIntervalMs?: number;
}

interface Leaf {
  certificate: PassCertificate;
  channel: string | null;
}
interface Memory {
  /** Channel id -> its targets, from the definition this gateway last read. */
  targets: Map<string, ProbeTarget[]>;
  /** Channel id -> the change key its targets were last probed at. */
  probed: Map<string, string>;
  /**
   * The engine's complete channel list of the last inventory pass. Undefined until one ran
   * since this gateway started: the targets are not in memory yet.
   */
  changeKeys: ReadonlyMap<string, string> | undefined;
  /** When a requested full pass was last accepted. */
  requestedAt: number | undefined;
  fullAt: number | undefined;
  nextFullAt: number;
  /** The partner switch at the last full pass. */
  partner: boolean;
  pass: number;
  /** Frames of the last pass that the link did not take: sent again, never probed again. */
  pending: Payload<'tls_probes'>[];
  leaves: Leaf[];
  /** The leaves are those of a full, complete pass (and of the partial passes since). */
  leavesFull: boolean;
  busy: Promise<void>;
}

/** A stable place in the day per engine, so the engines of a gateway do not probe at once. */
function slotOf(engineId: string, interval: number): number {
  let hash = 0;
  for (const char of engineId) hash = (hash * 31 + char.charCodeAt(0)) >>> 0;
  return hash % interval;
}

export class TlsProbeSync {
  readonly #deps: TlsProbeDeps;
  readonly #engines = new Map<string, Memory>();

  constructor(deps: TlsProbeDeps) {
    this.#deps = deps;
  }

  /**
   * The leaf certificates of the engine's last passes for the certificate pass, with source
   * `handshake`: own for a listener and the admin server, partner for a sender. Undefined
   * until a pass was made.
   */
  handshakeCertificates(
    engineId: string,
  ): { state: 'ok' | 'none'; certificates: PassCertificate[] } | undefined {
    const memory = this.#engines.get(engineId);
    if (memory === undefined || memory.fullAt === undefined) return undefined;
    return {
      state: memory.leavesFull ? 'ok' : 'none',
      certificates: memory.leaves.map((leaf) => leaf.certificate),
    };
  }

  /**
   * After an inventory pass: `changeKeys` is the engine's complete channel list with each
   * channel's change key, `details` the channels whose definition was read on that pass.
   * Passes of one engine run one after the other.
   */
  run(
    engineId: string,
    changeKeys: ReadonlyMap<string, string>,
    details: readonly ProbeChannel[],
  ): Promise<void> {
    const memory: Memory = this.#engines.get(engineId) ?? {
      targets: new Map(),
      probed: new Map(),
      changeKeys: undefined,
      requestedAt: undefined,
      fullAt: undefined,
      nextFullAt: 0,
      partner: false,
      pass: 0,
      pending: [],
      leaves: [],
      leavesFull: false,
      busy: Promise.resolve(),
    };
    this.#engines.set(engineId, memory);
    memory.busy = memory.busy
      .then(() => this.#run(engineId, memory, changeKeys, details))
      .catch(() => undefined);
    return memory.busy;
  }

  /**
   * `gateway.run_tls_probe`: a full pass now for each of these engines, the same one the
   * daily timer runs (own listeners and the admin server; partner senders only while the
   * organization's switch is on). The answer is decided here, before any handshake:
   *
   *   - `probe_off`: the gateway's own switch is off, nothing is probed;
   *   - `not_ready`: no inventory pass ran since this gateway started, so the engine's
   *     targets are not in memory. Nothing is probed and nothing is sent: a pass over no
   *     targets would have the hub mark every stored row as gone;
   *   - `rate_limited`: a full pass, or a request for one, started within the hour.
   *
   * An accepted pass waits its turn behind a running one and is dropped if that one was a
   * full pass. It moves the daily slot on, so the day's pass is not made twice.
   */
  requestFull(engineIds: readonly string[]): RunTlsProbeResult {
    const result: RunTlsProbeResult = { accepted: [], skipped: [] };
    const interval = this.#deps.requestIntervalMs ?? RUN_TLS_PROBE_MIN_INTERVAL_MS;
    const recent = (at: number | undefined, now: number): boolean =>
      at !== undefined && now - at < interval;
    for (const engineId of engineIds) {
      const now = this.#deps.now();
      const memory = this.#engines.get(engineId);
      if (!this.#deps.enabled()) {
        result.skipped.push({ engine_id: engineId, code: 'probe_off' });
      } else if (memory === undefined || memory.changeKeys === undefined) {
        result.skipped.push({ engine_id: engineId, code: 'not_ready' });
      } else if (recent(memory.fullAt, now) || recent(memory.requestedAt, now)) {
        result.skipped.push({ engine_id: engineId, code: 'rate_limited' });
      } else {
        memory.requestedAt = now;
        memory.busy = memory.busy
          .then(() => {
            // The pass this one waited behind was a full one: its handshakes are fresh.
            if (memory.changeKeys === undefined || recent(memory.fullAt, this.#deps.now())) return;
            return this.#run(engineId, memory, memory.changeKeys, [], true);
          })
          .catch(() => undefined);
        result.accepted.push(engineId);
      }
    }
    this.#deps.log.info('tls_probe.requested', {
      accepted: result.accepted.length,
      skipped: result.skipped.length,
    });
    return result;
  }

  /**
   * M15 R3 (task 4.6): a full pass of one engine right after an install or roll back of a
   * certificate, so that the fingerprint its listeners presented before is not kept until
   * the next daily pass. Outside the hourly limit of `requestFull`, and called from that
   * one code path only. Nothing runs while the switch is off or before the first inventory
   * pass. Resolves when the pass has ended; never rejects.
   */
  afterRenewal(engineId: string): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (!this.#deps.enabled() || memory === undefined || memory.changeKeys === undefined) {
      return Promise.resolve();
    }
    memory.busy = memory.busy
      .then(() =>
        memory.changeKeys === undefined
          ? undefined
          : this.#run(engineId, memory, memory.changeKeys, [], true),
      )
      .catch(() => undefined);
    return memory.busy;
  }

  /** Resolves when the passes of an engine that are queued now have ended. Tests only. */
  idle(engineId: string): Promise<void> {
    return this.#engines.get(engineId)?.busy ?? Promise.resolve();
  }

  async #run(
    engineId: string,
    memory: Memory,
    changeKeys: ReadonlyMap<string, string>,
    details: readonly ProbeChannel[],
    requested = false,
  ): Promise<void> {
    const { log, now } = this.#deps;
    const endpoint = engineEndpoint(this.#deps.baseUrl(engineId) ?? '');
    if (endpoint === undefined) return;
    for (const channel of details) {
      memory.targets.set(channel.channel_id, targetsOf(channel, endpoint.host));
    }
    for (const id of [...memory.targets.keys()]) {
      if (!changeKeys.has(id)) {
        memory.targets.delete(id);
        memory.probed.delete(id);
      }
    }
    memory.changeKeys = changeKeys;
    if (!this.#deps.enabled()) return;
    if (memory.pending.length > 0 && !(await this.#flush(memory))) return;

    const startedAt = now();
    const partner = this.#deps.partner();
    const interval = this.#deps.intervalMs ?? TLS_PROBE_INTERVAL_MS;
    // Full: the first pass, the daily one, and the one after the partner switch changed
    // (on: the senders are probed now; off: their stored rows are marked as gone).
    const full =
      requested ||
      memory.fullAt === undefined ||
      startedAt >= memory.nextFullAt ||
      partner !== memory.partner;
    const changed = full
      ? []
      : details
          .map((channel) => channel.channel_id)
          .filter((id) => changeKeys.has(id) && memory.probed.get(id) !== changeKeys.get(id));
    if (!full && changed.length === 0) return;

    const scope = full ? [...memory.targets.keys()].sort() : changed;
    const all: ProbeTarget[] = full
      ? [{ channel_id: null, meta_data_id: null, direction: 'listener', ...endpoint }]
      : [];
    for (const id of scope) {
      for (const target of memory.targets.get(id) ?? []) {
        if (target.direction === 'listener' || partner) all.push(target);
      }
    }
    const targets = all.slice(0, TLS_PROBES_MAX);
    const skipped = all.length - targets.length;
    // A channel of the list whose definition was never read has unknown targets.
    const known = [...changeKeys.keys()].every((id) => memory.targets.has(id));
    const complete = skipped === 0 && (!full || known);

    const results = await pooled(targets, TLS_PROBE_CONCURRENCY, async (target) => ({
      target,
      probedAt: now(),
      shake: await probeEndpoint(target.host, target.port, this.#deps.timeoutMs),
    }));
    const probes: TlsProbe[] = results.map(({ target, probedAt, shake }) => ({
      ...target,
      outcome: shake.outcome,
      tls_version: shake.tls_version,
      cipher: shake.cipher,
      leaf_fingerprint_sha256: shake.leaf?.fingerprint_sha256 ?? null,
      leaf_not_before: shake.leaf?.not_before ?? null,
      leaf_not_after: shake.leaf?.not_after ?? null,
      chain_valid: shake.chain_valid,
      hostname_match: shake.hostname_match,
      probed_at: probedAt,
    }));

    // Whatever the link does with the frames, these handshakes were made: the next ones
    // wait for the next day or the next revision. A pass is never probed twice.
    const leaves = results.flatMap(({ target, shake }): Leaf[] =>
      shake.leaf === null
        ? []
        : [
            {
              channel: target.channel_id,
              certificate: {
                source: 'handshake',
                ownership: target.direction === 'listener' ? 'own' : 'partner',
                alias: `${target.host}:${target.port}`.slice(0, 255),
                ...shake.leaf,
                has_private_key: false,
                channel_ids: target.channel_id === null ? [] : [target.channel_id],
              },
            },
          ],
    );
    if (full) {
      memory.fullAt = startedAt;
      const slot = slotOf(engineId, interval);
      let next = Math.floor(startedAt / interval) * interval + slot;
      while (next < startedAt + interval / 2) next += interval;
      memory.nextFullAt = next;
      memory.partner = partner;
      memory.probed = new Map([...changeKeys].filter(([id]) => memory.targets.has(id)));
      memory.leaves = leaves;
      memory.leavesFull = complete;
    } else {
      for (const id of changed) memory.probed.set(id, changeKeys.get(id) as string);
      memory.leaves = [
        ...memory.leaves.filter((leaf) => leaf.channel === null || !changed.includes(leaf.channel)),
        ...leaves,
      ];
    }

    const outcomes: Record<string, number> = {};
    for (const probe of probes) outcomes[probe.outcome] = (outcomes[probe.outcome] ?? 0) + 1;
    try {
      memory.pending = splitTlsProbes(
        { engine_id: engineId, taken_at: startedAt, complete, full, partner, skipped, probes },
        ++memory.pass,
      );
    } catch {
      memory.pending = [];
      return log.warn('tls_probe.failed', { engine_id: engineId, code: 'bad_probes' });
    }
    const sent = await this.#flush(memory);
    log.info('tls_probe.done', {
      engine_id: engineId,
      probes: probes.length,
      full,
      complete,
      partner,
      skipped,
      sent,
      ...outcomes,
    });
    this.#deps.onPass?.(engineId);
  }

  /** Sends the frames that wait. False when the link did not take them: they wait on. */
  async #flush(memory: Memory): Promise<boolean> {
    for (const frame of memory.pending) {
      if (!(await this.#deps.send(frame))) return false;
    }
    memory.pending = [];
    return true;
  }
}
