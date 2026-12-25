/**
 * M30 L4a (openspec/changes/m30-safe-view): the two reads of the Safe view, built on this
 * gateway.
 *
 * `read.message_view`: the gateway reads the content of one message from the engine, builds
 * the view (structure, made-up values, stand-ins, findings; packages/protocol message-view),
 * and answers with the view only. The content lives in one function's local variables and is
 * referenced by nothing once that function returns: not by the answer, not by this module,
 * not by a log line.
 *
 * `read.message_trace`: a stand-in is resolved in the table of this gateway and the engine's
 * own message search looks for the real value. The answer holds message ids only. A stand-in
 * the table does not hold and one without a hit give the same answer.
 *
 * Nothing here can turn the view off: there is no switch, no option and no caller that gets
 * the content (L4b adds its setting in `showValue`'s caller, not here).
 */
import { randomInt } from 'node:crypto';
import { runRead } from '@fivo/engine-connector';
import type { EngineSession, ReadLimits } from '@fivo/engine-connector';
import { MESSAGE_TRACE_LIMITS, MESSAGE_VIEW_LIMITS, buildStagesView } from '@fivo/protocol';
import type { MessageFormat, StagesView, StandIns } from '@fivo/protocol';

/** What the two reads ask of the gateway's table (apps/gateway/src/stand-in-table.ts). */
export interface SafeViewTable extends StandIns {
  resolve(standIn: string): { kind: string; real: string } | undefined;
  saveSoon(): void;
}

/**
 * The engine calls that fetch content are closed by the allow-list unless the engine's
 * content switch is on (D-155). The Safe view needs no such switch (Rob, 2026-12-24), so
 * those calls are opened for one engine only while one of the two reads here runs for it,
 * and closed again when it ends, also when it fails. What the calls return goes nowhere but
 * into the view builder and the id list above. The first check of a content read for a
 * person or an agent (ReadRunner.check) does not look here: it stays closed.
 */
export class ViewGrant {
  readonly #running = new Map<string, number>();
  active(engineId: string): boolean {
    return (this.#running.get(engineId) ?? 0) > 0;
  }
  async during<T>(engineId: string, run: () => Promise<T>): Promise<T> {
    this.#running.set(engineId, (this.#running.get(engineId) ?? 0) + 1);
    try {
      return await run();
    } finally {
      const left = (this.#running.get(engineId) ?? 1) - 1;
      if (left <= 0) this.#running.delete(engineId);
      else this.#running.set(engineId, left);
    }
  }
}

/** All the views of one read together, in milliseconds. What is not built by then is left out. */
export const VIEW_READ_MAX_MS = 5_000;

/** The engine's data type of a stage as the format to try first; anything else is sniffed. */
const HINTS: Readonly<Record<string, MessageFormat>> = {
  HL7V2: 'hl7v2',
  XML: 'xml',
  JSON: 'json',
  FHIR: 'fhir',
  DELIMITED: 'csv',
};

type Args = Record<string, unknown>;

export interface ViewReadDeps {
  session: EngineSession;
  table: SafeViewTable;
  limits: ReadLimits;
  now: () => number;
  /** Tests only: handed the content record, to watch that nothing keeps it. */
  contentSeen?: ((content: object) => void) | undefined;
}

interface Stage {
  stage?: unknown;
  data_type?: unknown;
  content?: unknown;
}

export async function messageViewRead(deps: ViewReadDeps, args: Args): Promise<Args> {
  const wanted = Array.isArray(args.stages) ? new Set(args.stages.map(String)) : null;
  // The content. From here to the return it is held by `content` alone.
  const content = await runRead(
    deps.session,
    'read.message_content',
    {
      channel_id: args.channel_id,
      message_id: args.message_id,
      ...(args.meta_data_id === undefined ? {} : { meta_data_id: args.meta_data_id }),
    },
    deps.limits,
    deps.now,
  );
  deps.contentSeen?.(content);
  const all = Array.isArray(content.connectors) ? (content.connectors as Args[]) : [];
  const connectors: { meta_data_id: number; view: StagesView }[] = [];
  const started = deps.now();
  let more = all.length > MESSAGE_VIEW_LIMITS.maxConnectors;
  const view = { now: deps.now, random: (below: number) => randomInt(below), standIns: deps.table };
  try {
    for (const connector of all.slice(0, MESSAGE_VIEW_LIMITS.maxConnectors)) {
      if (deps.now() - started > VIEW_READ_MAX_MS) {
        more = true;
        break;
      }
      const stages = (Array.isArray(connector.stages) ? (connector.stages as Stage[]) : [])
        .filter((stage) => wanted === null || wanted.has(String(stage.stage)))
        .map((stage) => {
          const hint = HINTS[String(stage.data_type).toUpperCase()];
          return {
            stage: String(stage.stage),
            // A stage the engine stores encrypted, or an empty one, has no text: unreadable.
            text: typeof stage.content === 'string' ? stage.content : '',
            ...(hint === undefined ? {} : { hint }),
          };
        });
      connectors.push({
        meta_data_id: Number(connector.meta_data_id),
        view: buildStagesView(stages, view),
      });
    }
  } finally {
    // New stand-ins reach the disk in batches (at most once a minute), not once per view.
    deps.table.saveSoon();
  }
  return {
    channel_id: String(content.channel_id),
    message_id: Number(content.message_id),
    connectors,
    more_connectors: more,
  };
}

export async function messageTraceRead(deps: ViewReadDeps, args: Args): Promise<Args> {
  const channelId = String(args.channel_id);
  const limit = Math.min(Number(args.limit) || 20, MESSAGE_TRACE_LIMITS.maxHits);
  const known = deps.table.resolve(String(args.stand_in));
  // Unknown: the same answer as no hit, and no call to the engine that could tell them apart
  // by more than its time.
  if (known === undefined) return { channel_id: channelId, message_ids: [], more: false };
  deps.table.saveSoon();
  // Bounded in time: the range asked for, at most `maxDays`; without one the last days.
  const day = 86_400_000;
  const to = typeof args.received_to === 'string' ? Date.parse(args.received_to) : deps.now();
  const asked =
    typeof args.received_from === 'string'
      ? Date.parse(args.received_from)
      : to - MESSAGE_TRACE_LIMITS.defaultDays * day;
  const from = Math.max(asked, to - MESSAGE_TRACE_LIMITS.maxDays * day, 0);
  if (!(from <= to)) return { channel_id: channelId, message_ids: [], more: false };
  const list = await runRead(
    deps.session,
    'read.message_list',
    {
      channel_id: channelId,
      limit,
      offset: 0,
      // A plain text search of the engine, never a pattern: the real value is data.
      text_search: known.real,
      received_from: new Date(from).toISOString(),
      received_to: new Date(to).toISOString(),
    },
    deps.limits,
    deps.now,
  );
  const messages = Array.isArray(list.messages) ? (list.messages as Args[]) : [];
  return {
    channel_id: channelId,
    message_ids: messages.slice(0, limit).map((message) => Number(message.message_id)),
    more: list.hasMore === true,
  };
}
