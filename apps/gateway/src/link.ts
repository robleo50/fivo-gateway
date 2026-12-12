/**
 * The link to Fivo: one WebSocket through the edge, with a long-poll fallback over HTTPS for
 * networks whose proxy blocks WebSockets. Both carry the same envelopes and both present the
 * gateway's client certificate.
 *
 * The hub speaks first (`hello` with a nonce and its clock); the gateway answers with `proof`,
 * the nonce signed with the private key of its certificate. The clock offset learned from
 * `hello` and every `heartbeat` lets deadlines be checked in hub time.
 *
 * The link is `up` once the proof has been handed to the hub. The hub may answer the proof
 * before that is known here (over long-poll the config can come back on the poll connection
 * before the POST that carried the proof returns), so what arrives between `hello` and `up`
 * is kept and handed on, in order, the moment the link is up. Nothing is dropped: a dropped
 * config would leave the gateway on its stored one, with controls it no longer has.
 */
import { createPrivateKey, sign } from 'node:crypto';
import https from 'node:https';
import WebSocket from 'ws';
import {
  ProtocolError,
  makeEnvelope,
  parseEnvelope,
  pollResponseSchema,
  toBase64Url,
} from '@fivo/protocol';
import type { AnyEnvelope, HostFacts, MessageType, Payload } from '@fivo/protocol';
import { proofBytes } from '@fivo/protocol/signing';
import type { Logger } from './log';
import { agentFor, describeProxy, proxyFor } from './proxy';

export interface TlsMaterial {
  key: string;
  cert: string;
  ca?: string[];
}

export interface LinkOptions {
  hubUrl: string;
  gatewayId: string;
  version: string;
  /** Where this gateway runs, read at each proof (M8f). Undefined: `proof` goes without it. */
  host?: () => HostFacts | undefined;
  tls: () => TlsMaterial;
  onMessage: (envelope: AnyEnvelope) => void;
  onUp: () => void;
  onDown: () => void;
  /**
   * Awaited before every connection attempt, the first and each one after a failure. The
   * gateway recovers an expired certificate here (M12 D). A failure in it never stops the
   * attempt that follows.
   */
  beforeConnect?: () => Promise<void>;
  log: Logger;
  backoffMinMs?: number;
  backoffMaxMs?: number;
  heartbeatMs?: number;
  /** While on long-poll, go back and try the WebSocket again this often. */
  webSocketRetryMs?: number;
  random?: () => number;
  /** Where HTTPS_PROXY and NO_PROXY are read from. Defaults to the process environment. */
  env?: Record<string, string | undefined>;
}

interface Transport {
  kind: 'websocket' | 'long-poll';
  send: (text: string) => Promise<void>;
  close: () => void;
}

/** The hub answered, but not with 200. Carries the status and nothing of the answer's body. */
export class HubStatusError extends Error {
  override name = 'HubStatusError';
  constructor(readonly status: number) {
    super(`the hub answered ${status}`);
  }
}

/** POSTs JSON and returns the parsed answer; throws on anything but 200. */
export function postJson(
  url: string,
  body: unknown,
  options: {
    tls?: Partial<TlsMaterial>;
    timeoutMs: number;
    signal?: AbortSignal;
    /** Where HTTPS_PROXY and NO_PROXY are read from. Defaults to the process environment. */
    env?: Record<string, string | undefined>;
  },
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const text = JSON.stringify(body);
    // Through the customer's proxy when one is set: a CONNECT tunnel, TLS inside it.
    const agent = agentFor(url, options.env);
    const request = https.request(
      url,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text) },
        timeout: options.timeoutMs,
        agent: agent ?? false,
        ...options.tls,
        ...(options.signal ? { signal: options.signal } : {}),
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('error', reject);
        response.on('end', () => {
          if (response.statusCode !== 200) {
            reject(new HubStatusError(response.statusCode ?? 0));
            return;
          }
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
          } catch {
            reject(new Error('the hub answer is not JSON'));
          }
        });
      },
    );
    request.on('timeout', () => request.destroy(new Error('the hub did not answer in time')));
    request.on('error', reject);
    request.end(text);
  });
}

/** Backoff with jitter: 1 s after the first failure, then anywhere up to a doubling cap. */
export function backoffDelay(attempt: number, min: number, max: number, random: number): number {
  const cap = Math.min(max, min * 2 ** Math.min(attempt, 30));
  return Math.round(min + random * (cap - min));
}

export class Link {
  state: 'down' | 'connecting' | 'up' = 'down';
  transport: Transport['kind'] | null = null;
  lastHeartbeatAt: number | null = null;
  heartbeatMs: number;
  readonly #options: LinkOptions;
  #offset = 0;
  #stopped = true;
  #current: Transport | undefined;
  #lastReceived = 0;
  #beat: NodeJS.Timeout | undefined;
  #wake: (() => void) | undefined;
  #loop: Promise<void> | undefined;
  /** Messages that arrived on a transport after its `hello` and before the link was up. */
  #early: { transport: Transport; envelopes: AnyEnvelope[] } | undefined;

  constructor(options: LinkOptions) {
    this.#options = options;
    this.heartbeatMs = options.heartbeatMs ?? 15_000;
  }

  /** The proxy the link goes through (`host:port (from HTTPS_PROXY)`), or null when direct. */
  get proxy(): string | null {
    const choice = proxyFor(this.#options.hubUrl, this.#options.env);
    return choice === undefined ? null : describeProxy(choice);
  }

  /** The hub's clock, as far as this gateway knows it. */
  hubNow(): number {
    return Date.now() + this.#offset;
  }

  start(): void {
    if (!this.#stopped) return;
    this.#stopped = false;
    this.#loop = this.#run();
  }

  async stop(): Promise<void> {
    this.#stopped = true;
    this.#current?.close();
    this.#wake?.();
    await this.#loop;
  }

  /** Drops the connection; the loop dials again (used after a certificate renewal). */
  reconnect(): void {
    this.#current?.close();
  }

  /** True once the message has been handed to the hub. False while the link is down. */
  async send<T extends MessageType>(type: T, payload: Payload<T>): Promise<boolean> {
    return this.sendEnvelope(makeEnvelope(type, payload, this.hubNow()) as AnyEnvelope);
  }

  async sendEnvelope(envelope: AnyEnvelope): Promise<boolean> {
    const transport = this.#current;
    if (this.state !== 'up' || transport === undefined) return false;
    try {
      await transport.send(JSON.stringify(envelope));
      return true;
    } catch {
      return false;
    }
  }

  async #run(): Promise<void> {
    const { backoffMinMs = 1000, backoffMaxMs = 60_000, random = Math.random, log } = this.#options;
    let attempt = 0;
    while (!this.#stopped) {
      this.state = 'connecting';
      let wasUp = false;
      const up = (): void => void (wasUp = true);
      try {
        await this.#options.beforeConnect?.().catch(() => undefined);
        if (this.#stopped) break;
        const opened = await this.#webSocket(up);
        if (!opened && !this.#stopped) {
          log.warn('link.websocket_unavailable');
          await this.#longPoll(up);
        }
      } catch (error) {
        log.warn('link.failed', { reason: error instanceof Error ? error.message : 'error' });
      }
      this.#down();
      if (this.#stopped) break;
      attempt = wasUp ? 0 : attempt + 1;
      const delay = backoffDelay(attempt, backoffMinMs, backoffMaxMs, random());
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, delay);
        this.#wake = () => {
          clearTimeout(timer);
          resolve();
        };
      });
    }
    this.state = 'down';
  }

  #down(): void {
    clearInterval(this.#beat);
    this.#current = undefined;
    this.#early = undefined;
    this.transport = null;
    if (this.state === 'up') {
      this.state = 'down';
      this.#options.log.warn('link.down');
      this.#options.onDown();
    }
  }

  /** Resolves when the socket has closed: true if it ever opened. */
  #webSocket(up: () => void): Promise<boolean> {
    return new Promise((resolve) => {
      const url = `${this.#options.hubUrl.replace(/^http/, 'ws')}/gateway`;
      const agent = agentFor(this.#options.hubUrl, this.#options.env);
      const socket = new WebSocket(url, {
        ...this.#options.tls(),
        handshakeTimeout: 10_000,
        ...(agent === undefined ? {} : { agent }),
      });
      let opened = false;
      const transport: Transport = {
        kind: 'websocket',
        send: (text) =>
          new Promise((sent, failed) =>
            socket.send(text, (error) => (error ? failed(error) : sent())),
          ),
        close: () => socket.terminate(),
      };
      socket.on('open', () => {
        opened = true;
        this.#current = transport;
      });
      socket.on('message', (data: WebSocket.RawData) => {
        this.#receive(parseJson(data.toString()), transport, up);
      });
      socket.on('error', () => undefined);
      socket.on('close', () => resolve(opened));
    });
  }

  async #longPoll(up: () => void): Promise<void> {
    const started = Date.now();
    const abort = new AbortController();
    const tls = this.#options.tls();
    let session: string | null = null;
    const post = (path: string, body: unknown, timeoutMs: number): Promise<unknown> =>
      postJson(`${this.#options.hubUrl}${path}`, body, {
        tls,
        timeoutMs,
        signal: abort.signal,
        ...(this.#options.env === undefined ? {} : { env: this.#options.env }),
      });
    const transport: Transport = {
      kind: 'long-poll',
      send: async (text) => {
        await post('/gateway/send', { session, messages: [JSON.parse(text)] }, 15_000);
      },
      close: () => abort.abort(),
    };
    this.#current = transport;
    const retryAfter = this.#options.webSocketRetryMs ?? 10 * 60_000;
    while (!this.#stopped && !abort.signal.aborted && Date.now() - started < retryAfter) {
      const answer = pollResponseSchema.parse(await post('/gateway/poll', { session }, 40_000));
      session = answer.session;
      for (const message of answer.messages) this.#receive(message, transport, up);
    }
  }

  #receive(raw: unknown, transport: Transport, up: () => void): void {
    const { log } = this.#options;
    let envelope: AnyEnvelope;
    try {
      envelope = parseEnvelope(raw);
    } catch (error) {
      const code = error instanceof ProtocolError ? error.code : 'malformed';
      // An old gateway says why it cannot talk to a newer hub instead of failing silently.
      log.error('link.message_refused', { code, reason: (error as Error).message });
      if (code === 'unsupported_version') transport.close();
      return;
    }
    this.#lastReceived = Date.now();
    if (envelope.type === 'hello') {
      this.#offset = envelope.payload.server_time - Date.now();
      this.#early = { transport, envelopes: [] };
      void this.#prove(envelope.payload.nonce, transport, up);
      return;
    }
    if (envelope.type === 'heartbeat') {
      const serverTime = envelope.payload.server_time;
      if (serverTime !== undefined) this.#offset = serverTime - Date.now();
      this.lastHeartbeatAt = Date.now();
      return;
    }
    if (this.state === 'up') {
      this.#options.onMessage(envelope);
      return;
    }
    // The proof is on its way and the hub has already answered it: kept until the link is up.
    const early = this.#early;
    if (early === undefined || early.transport !== transport) return;
    if (early.envelopes.length >= MAX_EARLY_MESSAGES) {
      // Never drop one and carry on: start again, the hub sends everything again.
      log.warn('link.too_many_early_messages');
      transport.close();
      return;
    }
    early.envelopes.push(envelope);
  }

  async #prove(nonce: string, transport: Transport, up: () => void): Promise<void> {
    const key = createPrivateKey(this.#options.tls().key);
    const host = this.#options.host?.();
    const proof = makeEnvelope(
      'proof',
      {
        nonce,
        signature: toBase64Url(sign('sha256', proofBytes(nonce), key)),
        gateway_id: this.#options.gatewayId,
        version: this.#options.version,
        ...(host === undefined ? {} : { host }),
      },
      this.hubNow(),
    );
    try {
      await transport.send(JSON.stringify(proof));
    } catch {
      transport.close();
      return;
    }
    if (this.#current !== transport) return;
    this.state = 'up';
    this.transport = transport.kind;
    this.lastHeartbeatAt = Date.now();
    up();
    this.#options.log.info('link.up', { transport: transport.kind });
    // What the hub sent while the proof was on its way, in the order it arrived: the config
    // first, so a command behind it meets the controls setting the hub has now.
    const early = this.#early?.transport === transport ? this.#early.envelopes : [];
    this.#early = undefined;
    for (const envelope of early) this.#options.onMessage(envelope);
    // Tells the hub at once that this side is up: it holds commands until it hears from us.
    void this.send('heartbeat', {});
    clearInterval(this.#beat);
    this.#beat = setInterval(() => {
      // Three missed heartbeats: the connection is dead even if the socket has not noticed.
      if (Date.now() - this.#lastReceived > 3 * this.heartbeatMs) transport.close();
      else void this.send('heartbeat', {});
    }, this.heartbeatMs);
    this.#options.onUp();
  }
}

/** More than a config and a few commands before the link is up is not a hub. */
const MAX_EARLY_MESSAGES = 64;

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
