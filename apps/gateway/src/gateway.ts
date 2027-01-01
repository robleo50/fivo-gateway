/** The gateway service: the link, the poller, the command runner and the local status page. */
import { agentDigestKey } from './agent-digests';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { SessionPool } from '@fivo/engine-connector';
import type { CertificateStoreWriter, EngineSessionOptions } from '@fivo/engine-connector';
import {
  ACCESS_REJECTED,
  PLUGIN_REJECTED,
  CERTIFICATES_REJECTED,
  CODE_USES_REFUSED,
  FACTS_REJECTED,
  SUPPORTING_DATABASES_RELEASED,
  configBodySchema,
  makeEnvelope,
  SealError,
  openCredentials,
  openDatabaseLogin,
  openSupportingDatabaseLogin,
  sameEngineAddress,
  openImportedKey,
} from '@fivo/protocol';
import type {
  AnyEnvelope,
  ConfigBody,
  DatabaseLogin,
  EngineCredentials,
  Envelope,
  SupportingDatabase,
} from '@fivo/protocol';
import { importSigningPublicKey, openSigned } from '@fivo/protocol/signing';
import { CommandRunner } from './commands';
import { MessageWriteRunner } from './message-writes';
import { ReadRunner } from './reads';
import { ViewGrant } from './safe-view-reads';
import { StandInTable } from './stand-in-table';
import { BackupRunner, diskCopyOf } from './backups';
import { collectHostFacts } from './host';
import { CertificateSync } from './certificates';
import type { HostScan } from './certificates';
import { TlsProbeSync, engineEndpoint } from './tls-probe';
import { AccessSync } from './access';
import { PluginSync } from './plugin';
import type { StoredRules } from './plugin';
import { EngineDatabaseSync } from './engine-database-pass';
import { secondLookOf } from './second-look/joint';
import { SupportingDatabases } from './supporting-databases';
import {
  defaultMirthHomes,
  noPropertiesLog,
  portOf,
  readScanSettings,
  placeOfEngine,
  scanKeystores,
} from './keystore-scan';
import type { EnginePlace } from './keystore-scan';
import { CodeUsesSync } from './code-uses';
import { InventorySync } from './inventory';
import { DeploymentFacts } from './deployments';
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
import { GuardedUpdate, Updater } from './update';
import type { UpdaterOptions } from './update';
import type { Identity, StateDir } from './state';
import { RenewalRunner } from './renewals';
import { RenewalStore } from './renewal-store';
import { RequestKeys } from './request-keys';
import { AssignBackups } from './assign-backups';
import { CertInstaller } from './cert-install';
import {
  probeFingerprint,
  probeHandshake,
  readInstallChannelFacts,
  readPluginVersion,
} from './cert-install-reads';
import { InstallJournals } from './install-journal';
import { StoreBackups } from './store-backups';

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
    /** M15: how often pending renewal pairs past their `keep_until` are deleted. */
    renewalSweepMs?: number;
    /** M15 R3: the first wait before an unfinished install is tried again at start. */
    renewalRecoveryMs?: number;
    webSocketRetryMs?: number;
    /** A refused certificate recovery is tried again after this long. One hour when left out. */
    recoveryRetryMs?: number;
  };
  /** Where HTTPS_PROXY and NO_PROXY are read from. Defaults to the process environment. */
  env?: Record<string, string | undefined>;
  queueLimits?: Partial<QueueLimits>;
  /** Test seam of the keystore scan: where an engine's address is. */
  placeOfEngine?: (baseUrl: string) => Promise<EnginePlace>;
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
  readonly codeUses: CodeUsesSync;
  readonly inventory: InventorySync;
  /** M13 CC3: the certificate pass, run with the inventory sync. */
  readonly certificates: CertificateSync;
  /** M13 CC2: the TLS handshake probe, run after the inventory sync. */
  readonly tlsProbe: TlsProbeSync;
  /** M13 CC4: the engine access pass (users, events from a cursor, pruner settings). */
  readonly access: AccessSync;
  /** M32 R1: the plugin pass; only for an engine whose signed config says `engine_plugin`. */
  readonly plugin: PluginSync;
  /** M30 L3: the pass over an engine's own database; only for an engine with a profile. */
  readonly database: EngineDatabaseSync;
  readonly supporting: SupportingDatabases;
  /** M17 F1: deployments and noticed saves; off unless the signed config says so. */
  readonly deployments: DeploymentFacts;
  readonly queue: DiskQueue;
  readonly pool = new SessionPool();
  readonly #options: GatewayOptions;
  readonly #identity: Identity;
  readonly #runner: CommandRunner;
  readonly #renewals: RenewalRunner;
  /** M15 R3: the install and roll back of a certificate renewal, and what it keeps. */
  readonly #installer: CertInstaller;
  readonly #journals: InstallJournals;
  /** Engine id -> the one sender of the store PUTs of that engine's session. */
  readonly #storeWriters = new Map<string, CertificateStoreWriter>();
  /** M23: engines whose stored login is held back (sealed for another address), for the log. */
  readonly #loginWithheld = new Set<string>();
  /** `gateway.update`, held back while an install or roll back of a certificate is open. */
  readonly #update: GuardedUpdate;
  /** M30 L4a: the stand-ins of the Safe view. On this host only, encrypted at rest. */
  #standIns: StandInTable | undefined;
  readonly #viewGrant = new ViewGrant();
  readonly #recoveries = new Set<string>();
  /** Journals of engines that are not in the config, each logged once. */
  readonly #orphanJournals = new Set<string>();
  #stopped = false;
  #renewalSweep: NodeJS.Timeout | undefined;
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
      afterPoll: (id, statuses, tookMs, snapshot) =>
        this.deployments.observe(id, statuses, tookMs, snapshot),
      // The engine came back or runs another version: one facts pass now, not at the timer.
      requestFacts: (id) => {
        // M32 R1: and the plugin list is read again (nothing without the switch).
        void this.plugin.restarted(id);
        return this.inventory.request(id);
      },
      // M20: and one access pass, for an engine with the lifecycle switch.
      requestAccess: (id, since) => this.access.request(id, since),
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
    this.plugin = new PluginSync({
      session: (id) => this.pool.get(id),
      send: (payload) => this.link.send('plugin', payload),
      refuse: (code, id) =>
        void this.link.send('error', { code, message: 'the rule set was refused', engine_id: id }),
      // A save the plugin recorded: the next inventory pass reads that channel again.
      saved: (id, channels) => this.inventory.reread(id, channels),
      now: () => this.link.hubNow(),
      log,
      commandKey: importSigningPublicKey(identity.command_public_key),
      cursors: {
        read: () => state.readJson<Record<string, unknown>>(FILES.plugin) ?? {},
        write: (cursors) => state.write(FILES.plugin, JSON.stringify(cursors), 0o600),
      },
      rules: {
        read: () => state.readJson<Record<string, StoredRules>>(FILES.pluginRules) ?? {},
        write: (sets) => state.write(FILES.pluginRules, JSON.stringify(sets), 0o600),
      },
    });
    this.database = new EngineDatabaseSync({
      login: (id) => this.#openDatabaseLogin(id),
      send: (payload) => this.link.send('engine_database', payload),
      now: () => this.link.hubNow(),
      log,
      pruneLimits: (id) => this.inventory.pruneLimits(id),
    });
    // M30 L6: the databases beside the engines. On demand only: no timer, no frame.
    this.supporting = new SupportingDatabases({
      login: (database) => this.#openSupportingLogin(database),
      now: () => this.link.hubNow(),
      log,
      secondLook: secondLookOf(state.dir, log),
    });
    this.certificates = new CertificateSync({
      send: (payload) => this.link.send('certificates', payload),
      now: () => this.link.hubNow(),
      log,
      // M13 CC3b: the keystore scan of the engine's host. Local file reads only.
      scan: (engineId) => this.#scan(engineId),
      handshake: (engineId) => this.tlsProbe.handshakeCertificates(engineId),
    });
    this.codeUses = new CodeUsesSync({
      send: (payload) => this.link.send('code_uses', payload),
      now: () => this.link.hubNow(),
      log,
    });
    this.inventory = new InventorySync({
      session: (id) => this.pool.get(id),
      send: (payload) => this.link.send('facts', payload),
      now: () => this.link.hubNow(),
      log,
      certificates: (id, session, channels) => this.certificates.run(id, session, channels),
      tlsProbe: (id, changeKeys, details) => this.tlsProbe.run(id, changeKeys, details),
      codeUses: (id, session, list) => this.codeUses.run(id, session, list),
    });
    this.deployments = new DeploymentFacts({
      state,
      session: (id) => this.pool.get(id),
      send: (payload) => this.link.send('deployments', payload),
      now: () => this.link.hubNow(),
      log,
      lastRead: (id) => this.inventory.lastRead(id),
      requestPass: (id) => this.inventory.run(id),
    });
    // M15 R2: pending renewal pairs, sealed in the state folder, and the commands on them.
    const sealedFiles = {
      state,
      orgId: identity.org_id,
      gatewayId: identity.gateway_id,
      sealingPublicKey: identity.sealing_public_key,
      sealingPrivateKey: () => state.sealingPrivateKey(),
    };
    const pending = new RenewalStore({ ...sealedFiles, now: () => this.link.hubNow() });
    // M29 C4: the keys of open signing requests, sealed in the state folder.
    const requestKeys = new RequestKeys({ ...sealedFiles, now: () => this.link.hubNow() });
    // M15 R3: the install and the roll back. The store writers come from the sessions
    // (#applyConfig) and are handed to this runner and to nothing else.
    this.#journals = new InstallJournals(sealedFiles);
    this.#installer = new CertInstaller({
      session: (id) => this.pool.get(id),
      writer: (id) => this.#storeWriters.get(id),
      pending,
      backups: new StoreBackups(sealedFiles),
      assignBackups: new AssignBackups(sealedFiles),
      journals: this.#journals,
      requestKeys,
      // M29 C4: the sealed key of an import opens here, with this gateway's own key, for
      // this organization, this gateway, the engine and the one action it was sealed for.
      openImport: (engineId, actionId, sealed) =>
        openImportedKey(
          state.sealingPrivateKey(),
          {
            orgId: identity.org_id,
            gatewayId: identity.gateway_id,
            engineId,
            renewalId: actionId,
          },
          sealed,
        ),
      channelFacts: (session, channelId) => {
        const engineId = [...this.#storeWriters.keys()].find((id) => this.pool.get(id) === session);
        const baseUrl = this.#config?.engines.find((e) => e.engine_id === engineId)?.base_url;
        return readInstallChannelFacts(session, channelId, engineEndpoint(baseUrl ?? '')?.host);
      },
      pluginVersion: readPluginVersion,
      probe: probeFingerprint,
      handshake: probeHandshake,
      probeEnabled: () => readScanSettings(state, options.env ?? process.env).tlsProbe,
      now: () => this.link.hubNow(),
      log,
    });
    this.#renewals = new RenewalRunner({
      session: (id) => this.pool.get(id),
      store: pending,
      now: () => this.link.hubNow(),
      log,
      installer: this.#installer,
      requestKeys,
      updateOpen: () => this.#update.open,
      afterRenewal: (id) => void this.#afterRenewal(id),
    });
    this.#update = new GuardedUpdate(
      new Updater({
        state,
        version: options.version,
        log,
        now: () => this.link.hubNow(),
        ...(options.env === undefined ? {} : { env: options.env }),
        ...options.update,
      }),
      () => this.#installer.anyBusy(),
    );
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
      update: this.#update,
      engineBusy: (id) => this.#installer.blocksEngine(id),
      discover: new Discoverer({
        orgId: identity.org_id,
        gatewayId: identity.gateway_id,
        sealingKey: () => state.sealingPrivateKey(),
        log,
        ...options.discover,
      }),
      reads: new ReadRunner({
        session: (id) => this.pool.get(id),
        log,
        lineage: (id) => this.plugin.lineage(id),
        // M30 L3: the live database read, on the engine's config as it stands now.
        database: async (id, args, issuedBy) => {
          const engine = this.#config?.engines.find((e) => e.engine_id === id);
          if (engine === undefined) return { status: 'failed', reason: 'engine_not_ready' };
          const outcome = await this.database.read(engine, args, issuedBy);
          return outcome.status === 'ok'
            ? { status: 'ok', data: outcome.data as Record<string, unknown> }
            : outcome;
        },
        // M30 L6: on a linked engine, as the config stands now.
        supporting: async (id, command, args, issuedBy) => {
          const engine = this.#config?.engines.find((e) => e.engine_id === id);
          if (engine === undefined) return { status: 'failed', reason: 'engine_not_ready' };
          return this.supporting.read(engine, command, args, issuedBy);
        },
        // Opened at the first Safe view read, not at the start: a gateway that never
        // builds a view keeps no key and no table file.
        standIns: {
          standIn: (kind, real) => this.#table().standIn(kind, real),
          resolve: (standIn) => this.#table().resolve(standIn),
          saveSoon: () => this.#standIns?.saveSoon(),
        },
        viewGrant: this.#viewGrant,
        digestKey: () => agentDigestKey(state),
      }),
      messageWrites: new MessageWriteRunner({ session: (id) => this.pool.get(id), log }),
      backups: new BackupRunner({ session: (id) => this.pool.get(id), log }),
      renewals: this.#renewals,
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
    // M15: a pending renewal pair is deleted at its `keep_until`, with or without a link:
    // now (the gateway may have been off for weeks) and every ten minutes.
    this.#sweepRenewals();
    this.#renewalSweep = setInterval(
      () => this.#sweepRenewals(),
      this.#options.timing?.renewalSweepMs ?? 10 * 60_000,
    );
    this.#renewalSweep.unref();
    log.info('gateway.started', {
      version: this.#options.version,
      gateway_id: this.#identity.gateway_id,
    });
  }

  #table(): StandInTable {
    this.#standIns ??= new StandInTable(this.#options.state, this.#options.log);
    return this.#standIns;
  }

  /** Stops everything and logs out of every engine. */
  async stop(): Promise<void> {
    this.#stopped = true;
    clearInterval(this.#renewal);
    clearInterval(this.#renewalSweep);
    this.poller.stop();
    this.inventory.stop();
    this.codeUses.stop();
    this.access.stop();
    this.plugin.stop();
    this.database.stop();
    await this.deployments.stop();
    await this.link.stop();
    await this.pool.close();
    // M30 L4a: the stand-ins of the last minute, written before the process ends.
    this.#standIns?.close();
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

  /**
   * M15 R3 (task 4.12): an unfinished journal is rolled back before any command that
   * changes its engine runs (the runner refuses those while the journal is there), and the
   * interrupted command is answered. An engine that does not answer yet is tried again with
   * growing waits. A journal that cannot be read stays and keeps installs refused.
   */
  #recoverRenewals(): void {
    const configured = this.#config?.engines;
    for (const { engineId } of this.#journals.list()) {
      if (configured !== undefined && !configured.some((one) => one.engine_id === engineId)) {
        // An engine this gateway no longer has: the journal is kept, blocks nothing, and is
        // named once.
        if (!this.#orphanJournals.has(engineId)) {
          this.#orphanJournals.add(engineId);
          this.#options.log.warn('renewal.journal_orphaned', { engine_id: engineId });
        }
        continue;
      }
      if (this.#recoveries.has(engineId) || this.pool.get(engineId) === undefined) continue;
      this.#recoveries.add(engineId);
      void this.#recoverRenewal(engineId).finally(() => this.#recoveries.delete(engineId));
    }
  }

  async #recoverRenewal(engineId: string): Promise<void> {
    let waitMs = this.#options.timing?.renewalRecoveryMs ?? 5_000;
    while (!this.#stopped) {
      const found = await this.#installer.recover(engineId).catch(() => 'retry' as const);
      if (found === undefined || found === 'blocked') return;
      if (found !== 'retry') {
        const now = this.link.hubNow();
        const payload = { command_id: found.commandId, ...found.outcome, at: now };
        // Into the disk queue first (the start of #sendResult), then the journal goes.
        void this.#sendResult(makeEnvelope('result', payload, now));
        this.#renewals.settled(engineId, found.commandId);
        return;
      }
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs).unref());
      waitMs = Math.min(waitMs * 2, 5 * 60_000);
    }
  }

  /**
   * M15 R3 (task 4.6): after an install or roll back, a full TLS probe pass of the engine,
   * then an inventory pass so that the certificate pass runs. With the tlsProbe switch off
   * the probe pass does nothing and only the certificate pass runs. A failure here changes
   * no result.
   */
  async #afterRenewal(engineId: string): Promise<void> {
    try {
      await this.tlsProbe.afterRenewal(engineId);
      this.certificates.forget(engineId);
      await this.inventory.run(engineId);
    } catch {
      this.#options.log.warn('renewal.after_pass_failed', { engine_id: engineId });
    }
  }

  #sweepRenewals(): void {
    try {
      this.#renewals.sweep();
    } catch {
      this.#options.log.warn('renewal.sweep_failed');
    }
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
    const place: EnginePlace =
      settings.keystoreScan && home === undefined && engine !== undefined
        ? await (this.#options.placeOfEngine ?? placeOfEngine)(engine.base_url)
        : 'unknown';
    const homes =
      home !== undefined
        ? [home]
        : place === 'this_machine'
          ? defaultMirthHomes(process.platform, env)
          : [];
    return scanKeystores({
      enabled: settings.keystoreScan,
      homes,
      javaHome: env.JAVA_HOME,
      // A home from the settings file is taken as it is; the defaults are told apart by port.
      httpsPort: home === undefined && engine !== undefined ? portOf(engine.base_url) : undefined,
      anotherMachine: place === 'another_machine',
      onNoProperties: (found, refused) => {
        // Local log only: which folders were tried and why none was the engine's home.
        this.#options.log.warn('certificates.no_properties', {
          engine_id: engineId,
          ...noPropertiesLog({
            homeSetting: home !== undefined,
            engineKnown: engine !== undefined,
            place,
            homes,
            found,
            refused,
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
    this.deployments.linkUp();
    await this.poller.snapshotAll();
    // A new link: the hub may have missed a pass, so every channel is read and sent again.
    // After the snapshots, so the hub knows every channel row the facts refer to.
    this.codeUses.linkUp();
    this.inventory.forget();
    this.certificates.linkUp();
    void this.inventory.runAll();
    void this.access.runAll();
    void this.plugin.runAll();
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
      case 'plugin_rules':
        // M32 R1: a signed rule set for one engine's plugin; checked, kept, passed on unread.
        return this.plugin.rules(envelope.payload);
      case 'plugin_ack':
        // M32 R1: the hub stored a turn: only now does that engine's cursor move.
        return this.plugin.acked(envelope.payload.engine_id, envelope.payload.turn);
      case 'error':
        log.warn('hub.error', { code: envelope.payload.code });
        if (envelope.payload.code === CERTIFICATES_REJECTED) {
          // The hub did not store a certificate pass: a hub that does not know a newer scan
          // code gets it again in older words, any other pass is sent again at the next sync.
          return this.certificates.rejected(envelope.payload.engine_id);
        }
        if (envelope.payload.code === ACCESS_REJECTED) {
          // The hub did not store an access pass: its events are read again.
          return this.access.rejected(envelope.payload.engine_id);
        }
        if (envelope.payload.code === PLUGIN_REJECTED) {
          // M32 R1: the hub did not store a plugin turn: that turn is read again.
          return this.plugin.rejected(envelope.payload.engine_id, envelope.payload.turn);
        }
        if (envelope.payload.code === FACTS_REJECTED) {
          // The hub did not store a pass: the next one sends every channel again.
          return this.inventory.forget(envelope.payload.engine_id);
        }
        if (envelope.payload.code === CODE_USES_REFUSED) {
          return this.codeUses.refused(envelope.payload.engine_id);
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
    // M30 L6 is not released: a `databases` part, whatever its form, is not looked at and not
    // taken, and the rest of the config is.
    const body = { ...(opened.body as Record<string, unknown>) };
    if (!SUPPORTING_DATABASES_RELEASED) delete body.databases;
    const parsed = configBodySchema.safeParse(body);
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
        // M15 R3: the session's one store writer, kept for the install runner only.
        storeWriter: (writer) => void this.#storeWriters.set(engine.engine_id, writer),
        // M10 AC2a: the allow-list asks the current config at every call.
        sensitiveReads: () => [
          ...(this.#config?.engines.find((e) => e.engine_id === engine.engine_id)
            ?.sensitive_reads ?? []),
          // M30 L4a: the content calls, only while a Safe view read runs for this engine.
          ...(this.#viewGrant.active(engine.engine_id) ? ['message_content' as const] : []),
        ],
        // Opened in memory at each login, bound to this organization, gateway and engine.
        credentials: async () => {
          const login = await this.#openLogin(engine.engine_id);
          if (login === undefined) throw new NoCredentialsError('no credentials for this engine');
          return login;
        },
      });
    }
    await this.pool.configure(sessions);
    for (const id of [...this.#storeWriters.keys()]) {
      if (!sessions.has(id)) this.#storeWriters.delete(id);
    }
    this.#recoverRenewals();
    this.poller.configure(config.engines);
    this.deployments.configure(config.engines);
    this.codeUses.configure(config.engines);
    this.inventory.configure(config.engines);
    this.access.configure(config.engines);
    this.plugin.configure(config.engines);
    // A first turn now, not at the timer: an engine that just got the switch is looked at.
    for (const engine of config.engines) void this.plugin.tick(engine.engine_id);
    this.database.configure(config.engines);
    this.supporting.configure(config.databases ?? []);
    log.info('config.applied', { seq: config.seq, engines: config.engines.length });
    if (fromHub) await this.poller.snapshotAll();
    else for (const engine of config.engines) void this.poller.poll(engine.engine_id);
  }

  /**
   * M30 L3: opens an engine's sealed database login, in memory, bound to this organization,
   * gateway and engine as the engine login is. Undefined when the engine has no profile. The
   * login carries the address it was sealed for; the session refuses another one.
   */
  async #openDatabaseLogin(engineId: string): Promise<DatabaseLogin | undefined> {
    const config = this.#config;
    const profile = config?.engines.find((e) => e.engine_id === engineId)?.database;
    if (config === undefined || profile === undefined) return undefined;
    return openDatabaseLogin(
      this.#options.state.sealingPrivateKey(),
      { orgId: config.org_id, gatewayId: config.gateway_id, engineId },
      profile.credentials,
    );
  }

  /** M30 L6: opens the sealed login of a supporting database, in memory, for one read. */
  async #openSupportingLogin(database: SupportingDatabase): Promise<DatabaseLogin | undefined> {
    const config = this.#config;
    if (config === undefined) return undefined;
    return openSupportingDatabaseLogin(
      this.#options.state.sealingPrivateKey(),
      { orgId: config.org_id, gatewayId: config.gateway_id, databaseId: database.database_id },
      database.credentials,
    );
  }

  /**
   * M13 CC4: the user name this gateway signs in to an engine with, opened from the sealed
   * credentials in memory for one comparison. Never logged, never sent.
   */
  async #ownUsername(engineId: string): Promise<string | undefined> {
    return (await this.#openLogin(engineId))?.username;
  }

  /**
   * The one place the running gateway opens an engine's stored login: in memory, bound to
   * this organization, gateway and engine, from the config as it is now. Undefined when the
   * engine has no login.
   *
   * M23, the address lock: a login that carries the address it was sealed for is handed out
   * only while the engine's address in the signed config is that same address
   * (sameEngineAddress). When it differs this throws a SealError before the session has the
   * login, so nothing is sent: no sign-in is tried, the engine reads as not reachable with
   * the fixed code `credentials_unreadable` (the stored login cannot be used for this
   * engine; sealing the login again for the address is the remedy), and no backoff is
   * started, so the next poll after a config whose address matches signs in at once. A
   * login without an address works as before.
   *
   * The login's `certSha256` is not compared here: after registration the pin in the config
   * rules (every connection is pinned to it before anything is sent), and a certificate
   * renewal changes that pin while the stored login keeps the old value.
   */
  async #openLogin(engineId: string): Promise<EngineCredentials | undefined> {
    const config = this.#config;
    const engine = config?.engines.find((e) => e.engine_id === engineId);
    if (config === undefined || engine === undefined || !engine.credentials) return undefined;
    const binding = { orgId: config.org_id, gatewayId: config.gateway_id, engineId };
    const login = await openCredentials(
      this.#options.state.sealingPrivateKey(),
      binding,
      engine.credentials,
    );
    if (login.baseUrl !== undefined && !sameEngineAddress(login.baseUrl, engine.base_url)) {
      // Logged once per engine until its address matches again: the id and a fixed code.
      if (!this.#loginWithheld.has(engineId)) {
        this.#loginWithheld.add(engineId);
        this.#options.log.warn('engine.login_withheld', {
          engine_id: engineId,
          code: 'address_mismatch',
        });
      }
      throw new SealError('the login was sealed for another address');
    }
    this.#loginWithheld.delete(engineId);
    return login;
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
