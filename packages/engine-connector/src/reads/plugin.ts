/**
 * M32 R1 (openspec change engine-plugin-watch, design.md "The contract"): the gateway's reads
 * of an engine's Fivo plugin. Read-only, on the allow-list.
 *
 *   plugin list  GET /extensions/plugins (the call `read.extensions` already makes): is there
 *                a plugin with the path `fivo` or the name `Fivo`? Nothing else is kept.
 *   status       GET /extensions/fivo/status
 *   records      GET /extensions/fivo/records?after=<number>&limit=<1..500>
 *   lineage      GET /extensions/fivo/lineage/next|previous?channel_id&message_id&limit
 *
 * Status and records are handed to the caller as parsed JSON: the gateway checks them
 * against the contract's schemas (@fivo/protocol engine-plugin.ts) and hashes each record's
 * line as the text it is. A lineage answer is rebuilt here from named fields: ids, numbers
 * and a fixed kind; anything else is `bad_answer`.
 */
import type { ReadCallKey } from '../read-calls';
import { ReadError } from './errors';
import { isObj, mapEntries, obj } from './mirth-json';

/** The calls of the gateway's plugin pass. */
export const PLUGIN_PASS_CALLS = [
  'plugins',
  'pluginStatus',
  'pluginRecords',
] as const satisfies readonly ReadCallKey[];

export interface PluginReader {
  json(
    key: ReadCallKey,
    params?: Record<string, string>,
    query?: Record<string, string>,
  ): Promise<unknown>;
}

export const ENGINE_PLUGIN_PATH = 'fivo';
export const ENGINE_PLUGIN_NAME = 'Fivo';

/** True when the engine's plugin list holds the Fivo plugin. */
export async function findEnginePlugin(r: PluginReader): Promise<boolean> {
  return mapEntries(await r.json('plugins')).some((entry) => {
    const meta = obj(entry.value);
    return meta.path === ENGINE_PLUGIN_PATH || (meta.name ?? entry.key) === ENGINE_PLUGIN_NAME;
  });
}

/** The plugin's status, as the JSON it answered. */
export const readPluginStatus = (r: PluginReader): Promise<unknown> => r.json('pluginStatus');

/** The records above `after`, at most `limit` (1 to 500), as the JSON the plugin answered. */
export function readPluginRecords(r: PluginReader, after: number, limit: number): Promise<unknown> {
  if (!Number.isSafeInteger(after) || after < 0 || !Number.isInteger(limit)) {
    throw new ReadError('engine_error');
  }
  return r.json('pluginRecords', {}, { after: String(after), limit: String(limit) });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HOP_KINDS = ['writer', 'script', 'other'];
const number = (value: unknown): number => {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new ReadError('bad_answer');
  }
  return value;
};
const channel = (value: unknown): string => {
  if (typeof value !== 'string' || !UUID.test(value)) throw new ReadError('bad_answer');
  return value.toLowerCase();
};

/** `read.message_lineage`: what a message became (`next`) or where it came from. */
export async function messageLineage(
  r: PluginReader,
  args: Record<string, unknown>,
  maxHops: number,
): Promise<Record<string, unknown>> {
  const direction = args.direction === 'previous' ? 'previous' : 'next';
  const body = await r.json(
    direction === 'next' ? 'pluginLineageNext' : 'pluginLineagePrevious',
    {},
    {
      channel_id: String(args.channel_id).toLowerCase(),
      message_id: String(args.message_id),
      limit: String(args.limit),
    },
  );
  if (!isObj(body) || !Array.isArray(body.hops) || typeof body.complete !== 'boolean') {
    throw new ReadError('bad_answer');
  }
  if (body.hops.length > maxHops) throw new ReadError('bad_answer');
  const hops = body.hops.map((raw: unknown) => {
    if (!isObj(raw) || typeof raw.kind !== 'string' || !HOP_KINDS.includes(raw.kind)) {
      throw new ReadError('bad_answer');
    }
    return {
      source_channel_id: raw.source_channel_id == null ? null : channel(raw.source_channel_id),
      source_message_id: raw.source_message_id == null ? null : number(raw.source_message_id),
      target_channel_id: channel(raw.target_channel_id),
      target_message_id: number(raw.target_message_id),
      at: number(raw.at),
      kind: raw.kind,
    };
  });
  return { direction, hops, complete: body.complete };
}
