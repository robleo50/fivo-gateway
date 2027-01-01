/**
 * The facts pass of the inventory sync (M11 IS1, docs/design/m11-inventory-sync.md).
 *
 * Per engine, every sync interval: one inventory read (the channel list with what changes
 * when a channel is saved, groups, tags, code template metadata, alerts, the server's facts
 * and stats), then one channel detail read for each channel that changed since this gateway
 * last sent it. The first pass after a start reads every channel; a quiet engine costs the
 * list read and nothing else. Once a day every channel is read again.
 *
 * A channel whose detail read failed is read again on the next pass, once, so a passing fault
 * recovers fast; while it keeps failing with the same change key it is then read at most once
 * every 60 minutes (2026-12-21). A changed key, `forget()` and the daily full pass read it at
 * once, and a read that works clears what was remembered.
 *
 * Read-only GETs on the runtime allow-list. The definitions are parsed into facts by
 * @fivo/engine-connector (filter and mask included) and dropped; what is sent is checked
 * against the strict facts schema and cut into `facts` frames. Only ids, counts and fixed
 * codes are logged: never a name, never a value.
 */
import {
  ReadError,
  inventoryReader,
  readChannelFacts,
  readInventoryList,
} from '@fivo/engine-connector';
import type { EngineSession, ReadTransport } from '@fivo/engine-connector';
import {
  CHANNEL_DETAIL_SPEC,
  CHANNEL_LIST_SPEC,
  CODE_TEMPLATE_SPEC,
  CONNECTOR_SPEC,
  ENGINE_ALERT_SPEC,
  ENGINE_FACT_SPEC,
  ENGINE_SAMPLE_SPEC,
  FACT_TEXT_MAX,
  FILTER_STEP_SPEC,
  GROUP_SPEC,
  LIBRARY_SPEC,
  METADATA_COLUMN_SPEC,
  READ_LIMITS,
  TAG_SPEC,
  TRANSFORMER_STEP_SPEC,
  connectorSecuritySchema,
  splitFacts,
} from '@fivo/protocol';
import type {
  ConnectorSecurityFacts,
  EngineConfig,
  EngineFacts,
  FactSpec,
  FactValue,
  Payload,
} from '@fivo/protocol';
import type { CodePassList } from './code-uses';
import type { PruneLimits } from './engine-database';
import type { Logger } from './log';
import { failureCode } from './poller';
import type { ProbeChannel } from './tls-probe';

/** engines.sync_poll_seconds' default. The signed config does not carry the value yet. */
export const FACTS_INTERVAL_MS = 300_000;
/** Every channel is read again this often, whatever the list says. */
export const FULL_REFRESH_MS = 24 * 60 * 60 * 1000;

/** A channel that keeps failing with the same change key is read again this often at most. */
export const FAILED_RETRY_MS = 60 * 60 * 1000;
/** The most failed channels one pass lists in the log, each on its own line. */
export const FAILED_LOG_MAX = 50;

type Row = Record<string, unknown>;

/** One row with exactly the spec's fields: a value of the wrong type or range reads as null. */
export function fit(spec: FactSpec, row: Row): Record<string, FactValue> {
  const out: Record<string, FactValue> = {};
  for (const [name, kind] of Object.entries(spec)) {
    const value = row[name];
    let kept: FactValue = null;
    if (typeof kind === 'number' || kind === 'text') {
      if (typeof value === 'string') {
        kept = value.slice(0, typeof kind === 'number' ? kind : FACT_TEXT_MAX);
      }
    } else if (kind === 'bool') {
      if (typeof value === 'boolean') kept = value;
    } else if (kind === 'texts') {
      if (Array.isArray(value)) {
        kept = value
          .filter((item): item is string => typeof item === 'string')
          .map((item) => item.slice(0, 64))
          .slice(0, 64);
      }
    } else if (typeof value === 'number' && Number.isFinite(value)) {
      if (kind === 'float') kept = value;
      else if (kind === 'int') {
        if (Number.isInteger(value) && Math.abs(value) <= 2_147_483_647) kept = value;
      } else if (Number.isSafeInteger(value) && value >= 0) kept = value;
    }
    out[name] = kept;
  }
  return out;
}

const rows = (value: unknown): Row[] => (Array.isArray(value) ? (value as Row[]) : []);
const texts = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];

/**
 * M29 C3c: the alias of a listener's assigned certificate, only for an engine whose config
 * has `certificate_alias_facts`. Left out otherwise, and when the read did not give one:
 * the hub then stores "not reported".
 */
function aliasFact(
  connector: Row,
  aliasFacts: boolean,
): { server_certificate_alias?: string | null } {
  if (!aliasFacts || !Object.hasOwn(connector, 'server_certificate_alias')) return {};
  const alias = connector.server_certificate_alias;
  if (alias === null) return { server_certificate_alias: null };
  return typeof alias === 'string' && alias !== '' && alias.length <= 255
    ? { server_certificate_alias: alias }
    : {};
}

/**
 * M34 T2: the security settings of a connector, only for an engine whose config has
 * `connection_security_facts`. Left out otherwise: the hub then stores nothing. What the read
 * gave is checked against the strict schema here, so a shape it refuses is sent as not known
 * and nothing else: one odd connector never costs the pass.
 */
function securityFact(
  connector: Row,
  securityFacts: boolean,
): { security?: ConnectorSecurityFacts } {
  if (!securityFacts) return {};
  const parsed = connectorSecuritySchema.safeParse(connector.security);
  return {
    security: parsed.success
      ? parsed.data
      : {
          encryption: 'not_known',
          own_certificate_alias: null,
          trusted_aliases: [],
          trusted_cut: false,
          trust_system: null,
          client_certificate: null,
        },
  };
}

/** Which optional connector facts the engine's config asks for. */
interface Switches {
  aliasFacts: boolean;
  securityFacts: boolean;
}

function detail(row: Row, { aliasFacts, securityFacts }: Switches): EngineFacts['details'][number] {
  return {
    ...fit(CHANNEL_DETAIL_SPEC, row),
    channel_id: String(row.channel_id),
    connectors: rows(row.connectors).map((connector) => ({
      ...fit(CONNECTOR_SPEC, connector),
      meta_data_id: Number(connector.meta_data_id),
      ...aliasFact(connector, aliasFacts),
      ...securityFact(connector, securityFacts),
      properties: rows(connector.properties).map((property) => ({
        name: String(property.name),
        value: typeof property.value === 'string' ? property.value : null,
      })),
      filter_steps: rows(connector.filter_steps).map((step) => ({
        ...fit(FILTER_STEP_SPEC, step),
        sequence_number: Number(step.sequence_number),
      })),
      transformer_steps: rows(connector.transformer_steps).map((step) => ({
        ...fit(TRANSFORMER_STEP_SPEC, step),
        sequence_number: Number(step.sequence_number),
        response: step.response === true,
      })),
    })),
    metadata_columns: rows(row.metadata_columns).map((column) => ({
      ...fit(METADATA_COLUMN_SPEC, column),
      name: String(column.name),
    })),
  };
}

/**
 * M40: each channel's message limit and its "prune errored messages" (off when the engine does not
 * give it, as the engine takes it). A channel the engine gave no metadata for is left out: its
 * limit is not known, which is not the same as none.
 */
function limitsOf(channels: readonly Row[]): PruneLimits['channels'] {
  return new Map(
    channels
      .filter((channel) => channel.last_modified !== null || channel.enabled !== null)
      .map((channel) => [
        String(channel.channel_id).toLowerCase(),
        {
          days:
            typeof channel.prune_metadata_days === 'number' ? channel.prune_metadata_days : null,
          errored: channel.prune_errored_messages === true,
        },
      ]),
  );
}

interface Memory {
  /** Channel id -> the change key of the definition this gateway last sent. */
  sent: Map<string, string>;
  /**
   * Channel id -> the enabled flag of the definition this gateway last read. Used only for
   * a channel whose list metadata gave no flag, so the hub is never left to assume one.
   */
  enabled: Map<string, boolean>;
  /** M17 F1: channel id -> last-modified time, as the last pass read the list. */
  modified?: Map<string, number | null>;
  /** M40: each channel's pruning limits, as the last pass read them from the list. */
  pruning?: PruneLimits;
  /**
   * Channel id -> the detail reads that failed in a row for one change key, and when the last
   * one was. Recorded only by a pass whose frames went out, like `sent`.
   */
  failing: Map<string, { key: string; count: number; at: number }>;
  /** M29 C3c: the engine's config asks for the alias of each listener's certificate. */
  aliasFacts: boolean;
  /** M34 T2: the engine's config asks for the security settings of each connector. */
  securityFacts: boolean;
  /** The pass `request` asked for that has not started yet, when there is one. */
  requested?: Promise<void> | undefined;
  pass: number;
  fullAt: number;
  timer: NodeJS.Timeout | undefined;
  busy: Promise<void>;
}

export interface InventoryDeps {
  session: (engineId: string) => EngineSession | undefined;
  send: (payload: Payload<'facts'>) => Promise<boolean>;
  now: () => number;
  log: Logger;
  intervalMs?: number;
  /**
   * M13 CC3: the certificate pass, after a facts pass that was sent, with the channel list
   * of that pass. It paces itself (at most every six hours per engine).
   */
  certificates?: (
    engineId: string,
    session: EngineSession,
    channels: readonly { channel_id: string; name: string }[],
  ) => Promise<void>;
  /**
   * M13 CC2: the TLS handshake probe, after a facts pass that was sent, with the change key
   * of every channel and the definitions read on that pass. It paces itself (once a day,
   * and a channel whose revision changed) and is not waited for.
   */
  tlsProbe?: (
    engineId: string,
    changeKeys: ReadonlyMap<string, string>,
    details: readonly ProbeChannel[],
  ) => Promise<void>;
  /**
   * M35 O2: the code pass (code-uses.ts), after a facts pass that was sent, so the hub knows the
   * channels it names. It paces itself and is not waited for. This pass itself reads no script.
   */
  codeUses?: (engineId: string, session: EngineSession, list: CodePassList) => Promise<void>;
}

export class InventorySync {
  readonly #deps: InventoryDeps;
  readonly #engines = new Map<string, Memory>();

  constructor(deps: InventoryDeps) {
    this.#deps = deps;
  }

  /** Makes the passes match the config. What is remembered about engines that stay is kept. */
  configure(engines: readonly EngineConfig[]): void {
    for (const [id, memory] of [...this.#engines]) {
      clearInterval(memory.timer);
      if (!engines.some((engine) => engine.engine_id === id)) this.#engines.delete(id);
    }
    for (const engine of engines) {
      const id = engine.engine_id;
      const aliasFacts = engine.certificate_alias_facts === true;
      const securityFacts = engine.connection_security_facts === true;
      const memory: Memory = this.#engines.get(id) ?? {
        sent: new Map(),
        enabled: new Map(),
        failing: new Map(),
        aliasFacts,
        securityFacts,
        pass: 0,
        fullAt: 0,
        timer: undefined,
        busy: Promise.resolve(),
      };
      if (memory.aliasFacts !== aliasFacts || memory.securityFacts !== securityFacts) {
        // A switch changed: every channel is read again, so each connector's answer
        // reaches the hub (or stops being sent) without waiting for the daily full pass.
        memory.aliasFacts = aliasFacts;
        memory.securityFacts = securityFacts;
        memory.sent.clear();
      }
      memory.timer = setInterval(
        () => void this.run(id),
        this.#deps.intervalMs ?? FACTS_INTERVAL_MS,
      );
      memory.timer.unref();
      this.#engines.set(id, memory);
    }
  }

  stop(): void {
    for (const memory of this.#engines.values()) clearInterval(memory.timer);
  }

  /** Forgets what was sent (of one engine, or of all): the next pass reads every channel. */
  forget(engineId?: string): void {
    for (const [id, memory] of this.#engines) {
      if (engineId === undefined || engineId === id) {
        memory.sent.clear();
        memory.failing.clear();
      }
    }
  }

  /**
   * Forgets what was sent of some channels of one engine: the next pass reads them again,
   * whatever their change key says (M32: the plugin recorded a save of them).
   */
  reread(engineId: string, channelIds: readonly string[]): void {
    const memory = this.#engines.get(engineId);
    if (memory === undefined) return;
    const wanted = new Set(channelIds.map((id) => id.toLowerCase()));
    for (const id of [...memory.sent.keys()]) {
      if (wanted.has(id.toLowerCase())) memory.sent.delete(id);
    }
    for (const id of [...memory.failing.keys()]) {
      if (wanted.has(id.toLowerCase())) memory.failing.delete(id);
    }
  }

  /**
   * M17 F1: channel id -> last-modified time, as the last pass of the engine read them from
   * the list, sent or not. Undefined until a pass has read the list.
   */
  lastRead(engineId: string): ReadonlyMap<string, number | null> | undefined {
    return this.#engines.get(engineId)?.modified;
  }

  /** M40: the pruning limits of the engine's channels as last read. Undefined until then. */
  pruneLimits(engineId: string): PruneLimits | undefined {
    return this.#engines.get(engineId)?.pruning;
  }

  runAll(): Promise<void> {
    return Promise.all([...this.#engines.keys()].map((id) => this.run(id))).then(() => undefined);
  }

  /** One pass of one engine. Passes of the same engine run one after the other. */
  run(engineId: string): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined) return Promise.resolve();
    memory.busy = memory.busy.then(() => this.#run(engineId, memory)).catch(() => undefined);
    return memory.busy;
  }

  /**
   * Asks for one pass of one engine, soon: it runs after the pass in hand. While a pass asked
   * for this way has not started, asking again adds none, so an engine that goes down and
   * comes back many times never has more than one pass waiting.
   */
  request(engineId: string): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined) return Promise.resolve();
    if (memory.requested !== undefined) return memory.requested;
    const pass = memory.busy
      .then(() => {
        memory.requested = undefined;
        return this.#run(engineId, memory);
      })
      .catch(() => undefined);
    memory.requested = pass;
    memory.busy = pass;
    return pass;
  }

  async #run(engineId: string, memory: Memory): Promise<void> {
    const { log, now, send } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return;
    const fail = (error: unknown) =>
      log.warn('facts.failed', {
        engine_id: engineId,
        code: error instanceof ReadError ? error.code : failureCode(error),
      });
    let list;
    try {
      list = await readInventoryList(inventoryReader(session, READ_LIMITS));
    } catch (error) {
      return fail(error);
    }
    memory.modified = new Map(
      list.channels.map((channel) => [
        String(channel.channel_id),
        typeof channel.last_modified === 'number' ? channel.last_modified : null,
      ]),
    );
    const startedAt = now();
    memory.pruning = { at: startedAt, channels: limitsOf(list.channels) };
    const full = startedAt - memory.fullAt >= FULL_REFRESH_MS;
    // The HTTP status of the detail read in hand, for the log: a number, never a body.
    let answered: number | undefined;
    const watched: ReadTransport = {
      call: async (spec) => {
        const response = await session.call(spec);
        answered = response.status;
        return response;
      },
    };
    const reader = inventoryReader(watched, READ_LIMITS, true);
    const details: EngineFacts['details'] = [];
    const read = new Map<string, string>();
    const probeChannels: ProbeChannel[] = [];
    let failed = 0;
    let waiting = 0;
    const failedIds: string[] = [];
    const failures: { channel_id: string; code: string; status: number | null }[] = [];
    for (const [channelId, key] of list.changeKeys) {
      if (!full && memory.sent.get(channelId) === key) continue;
      const before = memory.failing.get(channelId);
      if (
        !full &&
        before !== undefined &&
        before.key === key &&
        before.count >= 2 &&
        startedAt - before.at < FAILED_RETRY_MS
      ) {
        // It failed, and failed again on the quick retry: it waits for its hour.
        waiting++;
        continue;
      }
      answered = undefined;
      try {
        const facts = await readChannelFacts(reader, channelId);
        if (facts === undefined) throw new ReadError('bad_answer');
        if (typeof facts.enabled === 'boolean') memory.enabled.set(channelId, facts.enabled);
        else memory.enabled.delete(channelId);
        const row = detail(facts, memory);
        details.push(row);
        probeChannels.push({
          channel_id: row.channel_id,
          enabled: typeof facts.enabled === 'boolean' ? facts.enabled : null,
          connectors: row.connectors,
        });
        read.set(channelId, key);
      } catch (error) {
        // This channel is read again later; the rest of the pass still goes out.
        failed++;
        failedIds.push(channelId);
        failures.push({
          channel_id: channelId,
          code: error instanceof ReadError ? error.code : failureCode(error),
          status: answered ?? null,
        });
      }
    }
    if (failed > 0 || waiting > 0) {
      // Ids, fixed codes and status numbers only: never a name, a body or an error text.
      log.warn('facts.detail_failed', {
        engine_id: engineId,
        failed,
        waiting,
        listed: Math.min(failed, FAILED_LOG_MAX),
      });
      for (const failure of failures.slice(0, FAILED_LOG_MAX)) {
        log.warn('facts.detail_failed_channel', { engine_id: engineId, ...failure });
      }
    }
    let frames: Payload<'facts'>[];
    try {
      frames = splitFacts(
        {
          engine_id: engineId,
          taken_at: startedAt,
          engine: list.engine === null ? null : fit(ENGINE_FACT_SPEC, list.engine),
          sample: list.sample === null ? null : fit(ENGINE_SAMPLE_SPEC, list.sample),
          channels: list.channels.map((channel) => ({
            ...fit(CHANNEL_LIST_SPEC, {
              ...channel,
              // The engine's own flag: from the list's channel metadata, else from the
              // channel's definition as last read. Null only when neither gave one.
              enabled:
                typeof channel.enabled === 'boolean'
                  ? channel.enabled
                  : (memory.enabled.get(String(channel.channel_id)) ?? null),
            }),
            channel_id: String(channel.channel_id),
          })),
          details,
          groups: list.groups.map((group) => ({
            ...fit(GROUP_SPEC, group),
            group_id: String(group.group_id),
            channel_ids: texts(group.channel_ids),
          })),
          tags: list.tags.map((tag) => ({
            ...fit(TAG_SPEC, tag),
            tag_id: String(tag.tag_id),
            channel_ids: texts(tag.channel_ids),
          })),
          libraries:
            list.libraries?.map((library) => ({
              ...fit(LIBRARY_SPEC, library),
              library_id: String(library.library_id),
              enabled_channel_ids: texts(library.enabled_channel_ids),
              disabled_channel_ids: texts(library.disabled_channel_ids),
            })) ?? null,
          code_templates:
            list.code_templates?.map((template) => ({
              ...fit(CODE_TEMPLATE_SPEC, template),
              template_id: String(template.template_id),
            })) ?? null,
          alerts:
            list.alerts?.map((alert) => ({
              ...fit(ENGINE_ALERT_SPEC, alert),
              alert_id: String(alert.alert_id),
            })) ?? null,
        },
        ++memory.pass,
      );
    } catch {
      return log.warn('facts.failed', { engine_id: engineId, code: 'bad_facts' });
    }
    for (const frame of frames) {
      // The link is down, or went down: nothing is remembered, the next pass sends it all.
      if (!(await send(frame))) return;
    }
    for (const id of [...memory.sent.keys()]) {
      if (!list.changeKeys.has(id)) memory.sent.delete(id);
    }
    for (const id of [...memory.enabled.keys()]) {
      if (!list.changeKeys.has(id)) memory.enabled.delete(id);
    }
    for (const id of [...memory.failing.keys()]) {
      if (!list.changeKeys.has(id)) memory.failing.delete(id);
    }
    for (const [id, key] of read) {
      memory.sent.set(id, key);
      memory.failing.delete(id);
    }
    // A channel whose read failed must be read again: forget what an earlier pass recorded
    // for it, or its unchanged key would make every later pass skip it. How soon it is read
    // again is counted per change key: the next pass once, then once every 60 minutes.
    for (const id of failedIds) {
      memory.sent.delete(id);
      const key = list.changeKeys.get(id) ?? '';
      const before = memory.failing.get(id);
      memory.failing.set(id, {
        key,
        count: before !== undefined && before.key === key ? before.count + 1 : 1,
        at: startedAt,
      });
    }
    if (full) memory.fullAt = startedAt;
    log.info('facts.sent', {
      engine_id: engineId,
      channels: list.channels.length,
      details: details.length,
      failed,
      parts: frames.length,
    });
    // Not waited for: a pass of many handshakes must not hold the next facts pass back.
    void this.#deps.tlsProbe?.(engineId, list.changeKeys, probeChannels).catch(() => undefined);
    const { changeKeys, libraries, code_templates: templates } = list;
    void this.#deps
      .codeUses?.(engineId, session, { changeKeys, libraries, templates })
      .catch(() => undefined);
    if (this.#deps.certificates !== undefined) {
      const named = list.channels.flatMap((channel) =>
        typeof channel.channel_id === 'string' && typeof channel.name === 'string'
          ? [{ channel_id: channel.channel_id, name: channel.name }]
          : [],
      );
      // Its own failures are its own: the facts pass above is already sent.
      await this.#deps.certificates(engineId, session, named).catch(() => undefined);
    }
  }
}
