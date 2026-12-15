/** The gateway service: the link, the poller, the command runner and the local status page. */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { SessionPool } from '@fivo/engine-connector';
import type { EngineSessionOptions } from '@fivo/engine-connector';
import {
  ACCESS_REJECTED,
  CERTIFICATES_REJECTED,
  FACTS_REJECTED,
  configBodySchema,
  makeEnvelope,
  openCredentials,
} from '@fivo/protocol';
import type { AnyEnvelope, ConfigBody, Envelope } from '@fivo/protocol';
import { importSigningPublicKey, openSigned } from '@fivo/protocol/signing';
import { CommandRunner } from './commands';
import { ReadRunner } from './reads';
import { BackupRunner, diskCopyOf } from './backups';
import { collectHostFacts } from './host';
import { CertificateSync } from './certificates';
import type { HostScan } from './certificates';
import { TlsProbeSync } from './tls-probe';
import { AccessSync } from './access';
import {
  defaultMirthHomes,
  noPropertiesLog,
  portOf,
  readScanSettings,
  resolvesToThisHost,
  scanKeystores,
} from './keystore-scan';
import { InventorySync } from './inventory';
import {
  RECOVERY_REFUSED_LINE,
  RecoveryRefused,
  certificateExpired,
  recoverCertificate,
  renewCertificate,
} from './enroll';
import { Link } from './link';
import type { Logger } from './log';
import { NoCredentialsError, Poller } from './poller';
import { DiskQueue } from './queue';
import type { QueueLimits } from './queue';
import { FILES } from './state';
import { Discoverer } from './discover';
import type { DiscovererOptions } from './discover';
import { Updater } from './update';
import type { UpdaterOptions } from './update';
import type { Identity, StateDir } from './state';

export interface GatewayOptions {
  state: StateDir;
  version: string;
  /** The build label /healthz reports, as the api, worker and web do. Defaults to version. */
  build?: string;
  log: Logger;
  /** The status page: 127.0.0.1 unless the LAN flag is set. Port 0 picks a free one. */
  statusPort?: number;
  statusLan?: boolean;
  /** Shorter times, for tests. */
  timing?: {
    backoffMinMs?: number;
    backoffMaxMs?: number;
    heartbeatMs?: number;
    repollMs?: number;
    webSocketRetryMs?: number;
    /** A refused certificate recovery is tried again after this long. One hour when left out. */
    recoveryRetryMs?: number;
  };
  /** Where HTTPS_PROXY and NO_PROXY are read from. Defaults to the process environment. */
  env?: Record<string, string | undefined>;
  queueLimits?: Partial<QueueLimits>;
  /** Test seam of the keystore scan: whether an engine's address is this machine. */
  resolvesToThisHost?: (baseUrl: string) => Promise<boolean>;
  /** Test seams of `gateway.update`: the platform, a fake release server, the task runner. */
  update?: Pick<UpdaterOptions, 'platform' | 'installDir' | 'source' | 'run'>;
  /** Test seams of `gateway.discover_engine`: the cap, and which ports may be reached. */
  discover?: Pick<DiscovererOptions, 'capMs' | 'portAllowed' | 'discover'>;
}

export interface GatewayStatus {
  version: string;
  gateway_id: string;
  link: {
    state: string;
    transport: string | null;
    last_heartbeat_at: string | null;
    /** `host:port (from HTTPS_PROXY)` when the link goes through a proxy. */
    proxy: string | null;
  };
  certificate: { expires_at: string | null; days_left: number | null };
  engines: {
    engine_id: string;
    answering: boolean;
    code: string;
    controls_enabled: boolean;
    channels: number;
  }[];
  queue: { waiting: number; dropped: number };
  config_seq: number | null;
}

export class Gateway {
  readonly link: Link;
  readonly poller: Poller;
  /** M11 IS1: the facts pass of each engine. */
  readonly inventory: InventorySync;
  /** M13 CC3: the certificate pass, run with the inventory sync. */
  readonly certificates: CertificateSync;
  /** M13 CC2: the TLS handshake probe, run after the inventory sync. */
  readonly tlsProbe: TlsProbeSync;
  /** M13 CC4: the engine access pass (users, events from a cursor, pruner settings). */
  readonly access: AccessSync;
  readonly queue: DiskQueue;
  readonly pool = new SessionPool();
  readonly #options: GatewayOptions;
  readonly #identity: Identity;
  readonly #runner: CommandRunner;
  #config: ConfigBody | undefined;
  #settingsWarned = false;
  #status: http.Server | undefined;
  #renewal: NodeJS.Timeout | undefined;
  #chainWarned = false;
  /** When Fivo last refused a recovery; the next try waits an hour from it. */
  #recoveryRefusedAt: number | undefined;
  #recoveryFailureLogged = false;
  #recovering: Promise<boolean> | undefined;

  constructor(options: GatewayOptions) {
    const { state, log, timing = {} } = options;
    const startedAt = Date.now();
    const identity = state.identity();
    if (identity === undefined)
      throw new Error('this gateway is not enrolled: run `fivo-gateway enroll`');
    this.#options = options;
    this.#identity = identity;
    this.queue = new DiskQueue(state, options.queueLimits);
    this.link = new Link({
      hubUrl: identity.hub_url,
      gatewayId: identity.gateway_id,
      version: options.version,
      // Read at every proof: the switch and the updater's outcome can change while running.
      host: () => collectHostFacts(state, startedAt),
      tls: () => {
        const material = state.tls();
        // An older install without chain.pem: the leaf goes alone, which an edge that trusts
        // only the root refuses. Said once; the next renewal stores the chain again.
        if (!this.#chainWarned && state.intermediates() === undefined) {
          this.#chainWarned = true;
          log.warn('link.chain_missing');
        }
        return material;
      },
      onMessage: (envelope) => void this.#onMessage(envelope),
      onUp: () => void this.#onUp(),
      onDown: () => undefined,
      // At start and before every attempt after a failed one: an expired certificate is
      // recovered first, because the edge refuses it before any path (M12 D).
      beforeConnect: async () => void (await this.#recoverIfExpired()),
      log,
      ...timing,
      ...(options.env === undefined ? {} : { env: options.env }),
    });
    this.poller = new Poller({
      session: (id) => this.pool.get(id),
      send: (type, payload) => this.link.send(type, payload),
      queue: this.queue,
      now: () => this.link.hubNow(),
      log,
    });
    this.tlsProbe = new TlsProbeSync({
      send: (payload) => this.link.send('tls_probes', payload),
      now: () => this.link.hubNow(),
      log,
      baseUrl: (id) => this.#config?.engines.find((e) => e.engine_id === id)?.base_url,
      // Off unless the organization turned it on: the signed config says so.
      partner: () => this.#config?.probe_partner_endpoints === true,
      enabled: () => readScanSettings(state, options.env ?? process.env).tlsProbe,
      // The certificate pass of the next inventory sync sends the leaf certificates.
      onPass: (id) => this.certificates.forget(id),
    });
    this.access = new AccessSync({
      session: (id) => this.pool.get(id),
      send: (payload) => this.link.send('access', payload),
      now: () => this.link.hubNow(),
      log,
      ownUsername: (id) => this.#ownUsername(id),
      cursors: {
        read: () => state.readJson<Record<string, number>>(FILES.access) ?? {},
        write: (cursors) => state.write(FILES.access, JSON.stringify(cursors), 0o600),
      },
    });
    this.certificates = new CertificateSync({
      send: (payload) => this.link.send('certificates', payload),
      now: () => this.link.hubNow(),
      log,
      // M13 CC3b: the keystore scan of the engine's host. Local file reads only.
      scan: (engineId) => this.#scan(engineId),
      handshake: (engineId) => this.tlsProbe.handshakeCertificates(engineId),
    });
    this.inventory = new InventorySync({
      session: (id) => this.pool.get(id),
      send: (payload) => this.link.send('facts', payload),
      now: () => this.link.hubNow(),
      log,
      certificates: (id, session, channels) => this.certificates.run(id, session, channels),
      tlsProbe: (id, changeKeys, details) => this.tlsProbe.run(id, changeKeys, details),
    });
    this.#runner = new CommandRunner({
      orgId: identity.org_id,
      gatewayId: identity.gateway_id,
      commandKey: importSigningPublicKey(identity.command_public_key),
      state,
      engine: (id) => this.#config?.engines.find((engine) => engine.engine_id === id),
      session: (id) => this.pool.get(id),
      hubNow: () => this.link.hubNow(),
      progress: (payload) => void this.link.send('progress', payload),
      result: (payload) =>
        void this.#sendResult(makeEnvelope('result', payload, this.link.hubNow())),
      readStatus: (id) => this.#readStatus(id),
      afterControl: (id) => void this.poller.poll(id),
      tlsProbe: (ids) => this.tlsProbe.requestFull(ids),
      update: new Updater({
        state,
        version: options.version,
        log,
        now: () => this.link.hubNow(),
        ...(options.env === undefined ? {} : { env: options.env }),
        ...options.update,
      }),
      discover: new Discoverer({
        orgId: identity.org_id,
        gatewayId: identity.gateway_id,
        sealingKey: () => state.sealingPrivateKey(),
        log,
        ...options.discover,
      }),
      reads: new ReadRunner({ session: (id) => this.pool.get(id), log }),
      backups: new BackupRunner({ session: (id) => this.pool.get(id), log }),
      log,
      ...(timing.repollMs === undefined ? {} : { repollMs: timing.repollMs }),
    });
  }

  async start(): Promise<void> {
    const { state, log } = this.#options;
    // The config kept on disk, checked again: the gateway keeps polling while the link is down.
    const stored = state.readJson<unknown>(FILES.config);
    if (stored !== undefined) await this.#applyConfig(stored, false);
    if (this.#options.statusPort !== undefined)
      await this.#startStatusPage(this.#options.statusPort);
    this.link.start();
    this.#renewal = setInterval(() => void this.#renewIfDue(), 60 * 60_000);
    this.#renewal.unref();
    log.info('gateway.started', {
      version: this.#options.version,
      gateway_id: this.#identity.gateway_id,
    });
  }

  /** Stops everything and logs out of every engine. */
  async stop(): Promise<void> {
    clearInterval(this.#renewal);
    this.poller.stop();
    this.inventory.stop();
    this.access.stop();
    await this.link.stop();
    await this.pool.close();
    await new Promise<void>((resolve) =>
      this.#status ? this.#status.close(() => resolve()) : resolve(),
    );
    this.#options.log.info('gateway.stopped');
  }

  get statusPort(): number | undefined {
    return (this.#status?.address() as AddressInfo | null)?.port;
  }

  status(): GatewayStatus {
    const certificate = this.#options.state.certificate();
    const expires = certificate ? new Date(certificate.validTo) : null;
    const beat = this.link.lastHeartbeatAt;
    return {
      version: this.#options.version,
      gateway_id: this.#identity.gateway_id,
      link: {
        state: this.link.state,
        transport: this.link.transport,
        last_heartbeat_at: beat === null ? null : new Date(beat).toISOString(),
        proxy: this.link.proxy,
      },
      certificate: {
        expires_at: expires?.toISOString() ?? null,
        days_left: expires ? Math.floor((expires.getTime() - Date.now()) / 86_400_000) : null,
      },
      engines: this.poller.health().map((engine) => ({
        engine_id: engine.engine_id,
        answering: engine.health.reachable,
        code: engine.health.code,
        controls_enabled: engine.controls_enabled,
        channels: engine.channels,
      })),
      queue: { waiting: this.queue.size, dropped: this.queue.dropped },
      config_seq: this.#config?.seq ?? null,
    };
  }

  async #sendResult(envelope: Envelope<'result'>): Promise<void> {
    // M10 AC5: a result that carries a whole definition (a backup) never waits on disk. What
    // the queue keeps in its place is a failure with no data; it is removed once the real
    // answer is sent, and reaches the hub later only if the live send failed.
    const stub = diskCopyOf(envelope);
    if (stub !== envelope) {
      this.queue.putResult(stub);
      if (await this.link.sendEnvelope(envelope)) this.queue.removeResult(stub.id);
      return;
    }
    // On disk first: a result survives a crash or a drop between here and the hub.
    this.queue.putResult(envelope);
    if (await this.link.sendEnvelope(envelope)) this.queue.removeResult(envelope.id);
  }

  /**
   * The keystore scan of one engine (M13 CC3b). The home folder comes from the gateway's
   * settings file; the default install folders are tried only for an engine whose address
   * is this machine, so another host's engine never gets this host's keystore.
   */
  async #scan(engineId: string): Promise<HostScan> {
    const env = this.#options.env ?? process.env;
    const settings = readScanSettings(this.#options.state, env);
    if (settings.invalid && !this.#settingsWarned) {
      this.#settingsWarned = true;
      this.#options.log.warn('settings.invalid', { code: 'keystore_scan_off' });
    }
    const engine = this.#config?.engines.find((e) => e.engine_id === engineId);
    const home = settings.mirthHomes.get(engineId);
    // Nothing is looked up or listed while the scan is off.
    const thisHost =
      settings.keystoreScan &&
      home === undefined &&
      engine !== undefined &&
      (await (this.#options.resolvesToThisHost ?? resolvesToThisHost)(engine.base_url));
    const homes =
      home !== undefined ? [home] : thisHost ? defaultMirthHomes(process.platform, env) : [];
    return scanKeystores({
      enabled: settings.keystoreScan,
      homes,
      javaHome: env.JAVA_HOME,
      // A home from the settings file is taken as it is; the defaults are told apart by port.
      httpsPort: home === undefined && engine !== undefined ? portOf(engine.base_url) : undefined,
      onNoProperties: (found) => {
        // Local log only: which folders were tried and why none was the engine's home.
        this.#options.log.warn('certificates.no_properties', {
          engine_id: engineId,
          ...noPropertiesLog({
            homeSetting: home !== undefined,
            engineKnown: engine !== undefined,
            thisHost,
            homes,
            found,
          }),
        });
      },
    });
  }

  async #onUp(): Promise<void> {
    for (const envelope of this.queue.results()) {
      if (!(await this.link.sendEnvelope(envelope))) return;
      this.queue.removeResult(envelope.id);
    }
    await this.poller.drain();
    await this.poller.snapshotAll();
    // A new link: the hub may have missed a pass, so every channel is read and sent again.
    // After the snapshots, so the hub knows every channel row the facts refer to.
    this.inventory.forget();
    void this.inventory.runAll();
    void this.access.runAll();
  }

  async #onMessage(envelope: AnyEnvelope): Promise<void> {
    const { log } = this.#options;
    switch (envelope.type) {
      case 'config':
        return this.#applyConfig(envelope.payload, true);
      case 'command':
        return this.#runner.handle(envelope.payload);
      case 'cancel':
        return this.#runner.cancel(envelope.payload.command_id);
      case 'error':
        log.warn('hub.error', { code: envelope.payload.code });
        if (envelope.payload.code === CERTIFICATES_REJECTED) {
          // The hub did not store a certificate pass: the next sync sends it again.
          return this.certificates.forget(envelope.payload.engine_id);
        }
        if (envelope.payload.code === ACCESS_REJECTED) {
          // The hub did not store an access pass: its events are read again.
          return this.access.rejected(envelope.payload.engine_id);
        }
        if (envelope.payload.code === FACTS_REJECTED) {
          // The hub did not store a pass: the next one sends every channel again.
          return this.inventory.forget(envelope.payload.engine_id);
        }
        if (envelope.payload.code !== 'sequence_gap') return;
        if (envelope.payload.engine_id === undefined) return this.poller.snapshotAll();
        return this.poller.poll(envelope.payload.engine_id, true);
      default:
        return;
    }
  }

  async #applyConfig(payload: unknown, fromHub: boolean): Promise<void> {
    const { state, log } = this.#options;
    const refuse = (code: string): void => {
      log.error('config.refused', { code });
      if (fromHub) void this.link.send('error', { code, message: 'the config was refused' });
    };
    const opened = openSigned(
      'config',
      payload,
      importSigningPublicKey(this.#identity.command_public_key),
    );
    if (opened === undefined) return refuse('bad_config_signature');
    const parsed = configBodySchema.safeParse(opened.body);
    if (!parsed.success) return refuse('malformed_config');
    const config = parsed.data;
    if (
      config.org_id !== this.#identity.org_id ||
      config.gateway_id !== this.#identity.gateway_id
    ) {
      return refuse('config_for_another_gateway');
    }
    if (this.#config !== undefined && config.seq < this.#config.seq)
      return refuse('config_rollback');
    if (this.#config?.seq === config.seq) return;
    this.#config = config;
    // Kept with its signature, exactly as it arrived.
    if (fromHub) state.write(FILES.config, JSON.stringify(payload), 0o600);
    this.link.heartbeatMs = this.#options.timing?.heartbeatMs ?? config.heartbeat_interval_s * 1000;
    const sessions = new Map<string, EngineSessionOptions>();
    for (const engine of config.engines) {
      sessions.set(engine.engine_id, {
        baseUrl: engine.base_url,
        fingerprint: engine.fingerprint,
        serverId: engine.server_id,
        // M10 AC2a: the allow-list asks the current config at every call.
        sensitiveReads: () =>
          this.#config?.engines.find((e) => e.engine_id === engine.engine_id)?.sensitive_reads ??
          [],
        // Opened in memory at each login, bound to this organization, gateway and engine.
        credentials: async () => {
          const sealed = this.#config?.engines.find(
            (e) => e.engine_id === engine.engine_id,
          )?.credentials;
          if (!sealed) throw new NoCredentialsError('no credentials for this engine');
          const binding = {
            orgId: config.org_id,
            gatewayId: config.gateway_id,
            engineId: engine.engine_id,
          };
          return openCredentials(state.sealingPrivateKey(), binding, sealed);
        },
      });
    }
    await this.pool.configure(sessions);
    this.poller.configure(config.engines);
    this.inventory.configure(config.engines);
    this.access.configure(config.engines);
    log.info('config.applied', { seq: config.seq, engines: config.engines.length });
    if (fromHub) await this.poller.snapshotAll();
    else for (const engine of config.engines) void this.poller.poll(engine.engine_id);
  }

  /**
   * M13 CC4: the user name this gateway signs in to an engine with, opened from the sealed
   * credentials in memory for one comparison. Never logged, never sent.
   */
  async #ownUsername(engineId: string): Promise<string | undefined> {
    const config = this.#config;
    const sealed = config?.engines.find((e) => e.engine_id === engineId)?.credentials;
    if (config === undefined || !sealed) return undefined;
    const binding = { orgId: config.org_id, gatewayId: config.gateway_id, engineId };
    return (await openCredentials(this.#options.state.sealingPrivateKey(), binding, sealed))
      .username;
  }

  async #readStatus(engineId: string): Promise<Record<string, unknown>> {
    const session = this.pool.get(engineId);
    if (session === undefined) throw new Error('no session');
    const stats = await session.systemStats();
    const version = await session.version();
    await this.poller.poll(engineId, true);
    const { timestamp, ...numbers } = stats;
    return { version, stats: { ...numbers, at: timestamp.time } };
  }

  /**
   * M12 D. When the certificate has expired: asks Fivo for a new one by proof of the old key,
   * without the client certificate. True when a new certificate was stored. A certificate
   * that is still valid never comes this way. A refusal is logged as one line that tells the
   * operator to enroll again, and is not tried again for an hour; when Fivo cannot be
   * reached, the next connection attempt tries again.
   */
  #recoverIfExpired(): Promise<boolean> {
    this.#recovering ??= this.#recover().finally(() => void (this.#recovering = undefined));
    return this.#recovering;
  }

  async #recover(): Promise<boolean> {
    const { state, log } = this.#options;
    if (!certificateExpired(state)) return false;
    const retryMs = this.#options.timing?.recoveryRetryMs ?? 60 * 60_000;
    const refusedAt = this.#recoveryRefusedAt;
    if (refusedAt !== undefined && Date.now() - refusedAt < retryMs) return false;
    try {
      await recoverCertificate(state, this.#options.env);
      this.#recoveryRefusedAt = undefined;
      this.#recoveryFailureLogged = false;
      log.info('certificate.recovered');
      return true;
    } catch (error) {
      if (error instanceof RecoveryRefused) {
        this.#recoveryRefusedAt = Date.now();
        // One fixed line: nothing of the request or of Fivo's answer.
        log.error('certificate.recovery_refused', { next_step: RECOVERY_REFUSED_LINE });
      } else if (!this.#recoveryFailureLogged) {
        this.#recoveryFailureLogged = true;
        // Said once until a recovery goes through. No reason: an error text can name a host.
        log.warn('certificate.recovery_failed', { code: 'hub_not_reached' });
      }
      return false;
    }
  }

  /** Renews at two thirds of the certificate's life, over the authenticated connection. */
  async #renewIfDue(): Promise<void> {
    const { state, log } = this.#options;
    const certificate = state.certificate();
    if (certificate === undefined) return;
    // Expired while running: renewal would be refused at the edge. Recovery, then a new link.
    if (certificateExpired(state)) {
      if (await this.#recoverIfExpired()) this.link.reconnect();
      return;
    }
    const from = new Date(certificate.validFrom).getTime();
    const to = new Date(certificate.validTo).getTime();
    if (Date.now() < from + ((to - from) * 2) / 3) return;
    try {
      await renewCertificate(state, this.#options.env);
      log.info('certificate.renewed');
      this.link.reconnect();
    } catch (error) {
      log.error('certificate.renewal_failed', { reason: (error as Error).message });
    }
  }

  #startStatusPage(port: number): Promise<void> {
    const server = http.createServer((request, response) => {
      const send = (status: number, type: string, body: string): void => {
        response.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
        response.end(body);
      };
      if (request.method !== 'GET') return send(405, 'text/plain', 'read-only');
      const status = this.status();
      if (request.url === '/healthz') {
        return send(
          200,
          'application/json',
          JSON.stringify({ status: 'ok', build: this.#options.build ?? status.version }),
        );
      }
      if (request.url === '/status.json')
        return send(200, 'application/json', JSON.stringify(status));
      if (request.url === '/') return send(200, 'text/html; charset=utf-8', statusHtml(status));
      send(404, 'text/plain', 'not found');
    });
    this.#status = server;
    const host = this.#options.statusLan === true ? '0.0.0.0' : '127.0.0.1';
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, resolve);
    });
  }
}

const escapeHtml = (text: string): string =>
  text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function statusHtml(status: GatewayStatus): string {
  const rows: [string, string][] = [
    ['Version', status.version],
    ['Gateway', status.gateway_id],
    ['Link', `${status.link.state}${status.link.transport ? ` (${status.link.transport})` : ''}`],
    ['Last heartbeat', status.link.last_heartbeat_at ?? 'none yet'],
    ['Certificate expires', status.certificate.expires_at ?? 'not enrolled'],
    ['Queued messages', String(status.queue.waiting)],
    ...status.engines.map((engine): [string, string] => [
      `Engine ${engine.engine_id}`,
      `${engine.answering ? 'answering' : `not answering (${engine.code})`}, ${engine.channels} channels`,
    ]),
  ];
  const body = rows
    .map(
      ([name, value]) =>
        `<tr><th scope="row">${escapeHtml(name)}</th><td>${escapeHtml(value)}</td></tr>`,
    )
    .join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Fivo gateway status</title><style>body{font:16px/1.5 system-ui,sans-serif;margin:2rem;color:#111;background:#fff}th{text-align:left;padding:.25rem 1.5rem .25rem 0}td{padding:.25rem 0}</style></head><body><h1>Fivo gateway</h1><table>${body}</table></body></html>`;
}
