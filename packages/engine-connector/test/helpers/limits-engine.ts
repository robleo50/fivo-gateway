/**
 * Test only (M40 slice 4): an engine in memory that keeps a channel's metadata apart from its
 * definition, as Mirth Connect 4.5.2 and OIE 4.7.0 do (writes/channel-guard.ts, the trial of
 * 2026-12-27): a PUT whose definition equals the stored one is answered `true` before any time is
 * compared, the metadata and what stands beside it are stored as sent, and the revision stays.
 */
import { RuntimeAllowList, definitionJsonToXml, definitionXmlToJson } from '../../src/index';
import type { RequestSpec } from '../../src/index';
import { channelPut } from './engine-time-rule';

const BIG = 64 * 1024 * 1024;

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- tests read nested fields freely
export type Json = Record<string, any>;

export interface LimitsEngineHooks {
  /** Runs right before the engine takes a PUT; `n` counts from 1. */
  beforePut?: (engine: LimitsEngine, n: number) => void;
  /** Runs right after a PUT was stored, before the next read. */
  afterPut?: (engine: LimitsEngine, n: number) => void;
  /** Runs after the answer of the n-th read was made. */
  afterGet?: (engine: LimitsEngine, n: number) => void;
  /** Answers in place of the engine (`GET 2`, `PUT 1`); 'lost': the request throws. */
  instead?: (what: string) => { status: number; body: string } | 'lost' | undefined;
  /** The metadata the engine keeps of what was sent. */
  keep?: (metadata: Json, n: number) => Json;
}

export class LimitsEngine {
  readonly calls: RequestSpec[] = [];
  readonly #gate = new RuntimeAllowList();
  #gets = 0;
  #puts = 0;
  /** The channel without `exportData`; its revision is in it. */
  definition: Json;
  metadata: Json;
  /** Tags and dependencies: beside the metadata. */
  beside: Json;

  constructor(
    channel: Json,
    readonly hooks: LimitsEngineHooks = {},
  ) {
    const { exportData, ...definition } = structuredClone(channel);
    const { metadata, ...beside } = (exportData ?? {}) as Json;
    this.definition = definition;
    this.metadata = metadata as Json;
    this.beside = beside;
  }

  get channel(): Json {
    return {
      ...this.definition,
      exportData: {
        ...(this.metadata === undefined ? {} : { metadata: this.metadata }),
        ...this.beside,
      },
    };
  }

  get puts(): RequestSpec[] {
    return this.calls.filter((call) => call.method === 'PUT');
  }

  /** The two limits it holds. */
  get limits(): [number | undefined, number | undefined] {
    const settings = (this.metadata?.pruningSettings ?? {}) as Json;
    return [settings.pruneMetaDataDays, settings.pruneContentDays];
  }

  /** Somebody saves in the engine's own administrator. */
  save(change: (channel: { definition: Json; metadata: Json; beside: Json }) => void): void {
    const before = JSON.stringify({ ...this.definition });
    change(this);
    this.metadata.lastModified = { time: Date.now(), timezone: 'UTC' };
    if (JSON.stringify(this.definition) !== before) this.definition.revision += 1;
  }

  call = async (spec: RequestSpec) => {
    this.#gate.check(spec);
    this.calls.push(spec);
    const n = spec.method === 'GET' ? ++this.#gets : ++this.#puts;
    const headers = { date: new Date().toUTCString() };
    const other = this.hooks.instead?.(`${spec.method} ${n}`);
    if (other === 'lost') throw Object.assign(new Error('made-up'), { code: 'timeout' });
    if (other !== undefined) return { ...other, headers };
    if (spec.method === 'GET') {
      const body = definitionJsonToXml(JSON.stringify({ channel: this.channel }), BIG);
      this.hooks.afterGet?.(this, n);
      return { status: 200, body, headers };
    }
    this.hooks.beforePut?.(this, n);
    const { channel } = JSON.parse(definitionXmlToJson(spec.body?.text ?? '', BIG)) as Json;
    // Compared in the form a read gives, as the XML of both is the same engine's.
    const held = JSON.parse(
      definitionXmlToJson(definitionJsonToXml(JSON.stringify({ channel: this.channel }), BIG), BIG),
    ) as Json;
    const end = channelPut(held.channel as Json, channel as Json, new URLSearchParams(spec.query));
    if (end === 'refused') return { status: 200, body: '{"boolean":false}', headers };
    const { exportData, ...definition } = channel as Json;
    const { metadata, ...beside } = (exportData ?? {}) as Json;
    if (end === 'taken') {
      this.definition = { ...definition, revision: Number(this.definition.revision) + 1 };
    }
    this.metadata = this.hooks.keep?.(metadata as Json, n) ?? (metadata as Json);
    this.beside = beside;
    this.hooks.afterPut?.(this, n);
    return { status: 200, body: '{"boolean":true}', headers };
  };
}

export const LIMITS_CHANNEL = '11111111-2222-4333-8444-555555555555';
/** Stands in the definition: no result, log line, audit row or command may hold it. */
export const PLANTED = 'planted-value-4471';

/** The channel the gateway's and the route's tests start from: revision 4, both limits 30 days. */
export const limitsChannel = (settings: Json = {}, extra: Json = {}): Json => ({
  '@version': '4.5.2',
  id: LIMITS_CHANNEL,
  revision: 4,
  name: 'Made-up limits',
  description: PLANTED,
  sourceConnector: { metaDataId: 0, name: 'Source', properties: { password: PLANTED } },
  exportData: {
    metadata: {
      enabled: true,
      lastModified: { time: Date.parse('2026-12-20T10:00:00Z'), timezone: 'UTC' },
      pruningSettings: {
        pruneMetaDataDays: 30,
        pruneContentDays: 30,
        archiveEnabled: false,
        pruneErroredMessages: false,
        ...settings,
      },
      userId: 1,
    },
  },
  ...extra,
});

const keepTen = (metadata: Json): Json => ({
  ...metadata,
  pruningSettings: { ...metadata.pruningSettings, pruneMetaDataDays: 10 },
});
const at =
  (what: string, answer: { status: number; body: string } | 'lost') =>
  (asked: string): { status: number; body: string } | 'lost' | undefined =>
    asked === what ? answer : undefined;
/** Every failed end but `engine_not_ready` (no session) and the two of the XML writer. */
export const LIMITS_ENDS: [string, { hooks?: LimitsEngineHooks; start?: Json }][] = [
  ['limits_moved', { start: limitsChannel({ pruneMetaDataDays: 7 }) }],
  ['limits_put_back', { hooks: { keep: (m, n) => (n === 1 ? keepTen(m) : m) } }],
  ['limits_put_back_failed', { hooks: { keep: keepTen } }],
  ['stored_differs', { hooks: { afterPut: (e) => (e.metadata.enabled = false) } }],
  ['save_unverified', { hooks: { instead: at('PUT 1', 'lost') } }],
  ['number_not_kept', { start: limitsChannel({}, { note: '1.50' }) }],
  ['bad_definition', { start: limitsChannel({ more: 1 }) }],
  ['not_found', { hooks: { instead: at('GET 1', { status: 404, body: '' }) } }],
  [
    'answer_too_large',
    { hooks: { instead: at('GET 1', { status: 200, body: 'x'.repeat(4 * 1024 * 1024) }) } },
  ],
  ['bad_answer', { hooks: { instead: at('GET 1', { status: 200, body: 'made-up' }) } }],
  ['engine_error', { hooks: { instead: at('GET 1', { status: 500, body: '' }) } }],
  [
    'change_time_missing',
    {
      start: (() => {
        const start = limitsChannel();
        delete start.exportData.metadata.lastModified;
        return start;
      })(),
      hooks: { beforePut: (e) => (e.definition.description = 'by hand') },
    },
  ],
  [
    'change_time_ahead',
    {
      start: (() => {
        const start = limitsChannel();
        start.exportData.metadata.lastModified.time = Date.now() + 3_600_000;
        return start;
      })(),
      hooks: { beforePut: (e) => (e.definition.description = 'by hand') },
    },
  ],
];
