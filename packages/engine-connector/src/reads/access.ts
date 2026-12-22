/**
 * M13 CC4: the reads of the gateway's `access` pass (docs/design/m13-compliance-evidence.md,
 * "CC4 engine access audit (0063)"). Mirth Connect 4.5.2, read-only.
 *
 * Each function names the fields it keeps and reads no other: of a user never the e-mail
 * address, phone number, industry, description or anything of a password; of an event never
 * the attributes map, the patient id, the message id or the channel name; of the data pruner
 * only four settings, each asked for by its own key so that the archiver's options (a folder
 * and, where set, a password) are never in an answer.
 *
 * Source (tag 4.5.2 of nextgenhealthcare/connect):
 *   users     GET /users                 client/core/api/servlets/UserServletInterface.java:99
 *   events    GET /events                client/core/api/servlets/EventServletInterface.java:92
 *             (maxEventId, minEventId, offset, limit; newest first: "ORDER BY ID desc",
 *             server/dbconf/postgres/postgres-event.xml:48)
 *   pruner    GET /extensions/{extensionName}/properties?propertyKeys=
 *             client/core/api/servlets/ExtensionServletInterface.java:124-134, with the
 *             extension name "Data Pruner" (plugins/datapruner/DataPrunerService.java:36)
 *             and the keys enabled, archiveEnabled, pruneEvents and maxEventAge
 *             (DataPrunerService.java:86-98).
 *
 * The answer's shape, as fivo-test-mirth (4.5.2) gave it on 2026-12-12 with
 * `Accept: application/json` (values not kept; the fixture
 * test/fixtures/reads-4.5.2/pruner-settings.json has the same shapes with made-up values):
 *   ?propertyKeys=enabled         200 {properties:{property:{"@name","$": boolean}}}
 *   ?propertyKeys=pruneEvents     200 {properties:{property:{"@name","$": boolean}}}
 *   ?propertyKeys=archiveEnabled  200 {properties:{property:{"@name","$": string}}}
 *   ?propertyKeys=maxEventAge     200 {properties:{property:{"@name"}}}   (set, but empty)
 *   a key the extension does not have, or an unknown extension name: 200 {properties:null}
 * So one property is a bare object, not a list of one, and the engine's JSON writer turns
 * the texts "true", "false" and digits into JSON booleans and numbers. The name in the path
 * is "Data Pruner" with the blank as %20; "Data+Pruner" answers {properties:null}, and the
 * pruner's own servlet (/extensions/datapruner, plugins/datapruner/
 * DataPrunerServletInterface.java) has status, _start and _stop only: no settings.
 */
import type { ReadCallKey } from '../read-calls';
import { ReadError } from './errors';
import { bool, int, isObj, items, list, obj, str, time } from './mirth-json';

export const ACCESS_CALLS = [
  'users',
  'events',
  'prunerSettings',
  'lifecycleEvents',
] as const satisfies readonly ReadCallKey[];

export interface AccessReader {
  json(
    key: ReadCallKey,
    params?: Record<string, string>,
    query?: Record<string, string>,
  ): Promise<unknown>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IP = /^[0-9A-Fa-f:.%]{1,64}$/;
const ROLE_MAX = 64;

export interface EngineUserRead {
  mirth_user_id: number;
  username: string;
  first_name: string | null;
  last_name: string | null;
  role_text: string | null;
  last_login_at: number | null;
}

const name = (value: unknown): string | null => {
  const text = typeof value === 'string' ? value.trim().slice(0, 255) : '';
  return text === '' ? null : text;
};

/** The engine's users. Six named fields of each; a row without an id or a name is left out. */
export async function readEngineUsers(r: AccessReader): Promise<EngineUserRead[]> {
  return items(await r.json('users'), 'user').flatMap((raw): EngineUserRead[] => {
    const user = obj(raw);
    const id = int(user.id);
    const username = name(user.username);
    if (id === null || id < 0 || username === null) return [];
    const role = name(user.role) ?? name(user.organization);
    return [
      {
        mirth_user_id: id,
        username,
        first_name: name(user.firstName),
        last_name: name(user.lastName),
        role_text: role === null ? null : role.slice(0, ROLE_MAX),
        last_login_at: time(user.lastLogin),
      },
    ];
  });
}

export interface EngineEventRead {
  id: number;
  at: number;
  level: 'information' | 'warning' | 'error';
  /** The engine's fixed operation name; the gateway maps it to an action code and drops it. */
  name: string;
  outcome: 'success' | 'failure';
  user_id: number | null;
  ip_address: string | null;
  channel_id: string | null;
}

function eventOf(raw: unknown): EngineEventRead[] {
  const event = obj(raw);
  const id = int(event.id);
  const at = time(event.eventTime ?? event.dateTime);
  if (id === null || id < 1 || at === null) return [];
  const level = (str(event.level, 32) ?? '').toLowerCase();
  const ip = str(event.ipAddress, 64);
  const channel = str(event.channelId, 64);
  const user = int(event.userId);
  return [
    {
      id,
      at,
      level: level === 'warning' || level === 'error' ? level : 'information',
      name: str(event.name, 128) ?? '',
      outcome: (str(event.outcome, 32) ?? '').toLowerCase() === 'failure' ? 'failure' : 'success',
      user_id: user === null || user < 0 ? null : user,
      ip_address: ip !== null && IP.test(ip) ? ip : null,
      channel_id: channel !== null && UUID.test(channel) ? channel.toLowerCase() : null,
    },
  ];
}

/** The id of the engine's newest event, or 0 when it has none. */
export async function readEventHead(r: AccessReader): Promise<number> {
  const newest = items(await r.json('events', {}, { limit: '1' }), 'event').flatMap(eventOf);
  return newest.reduce((high, event) => Math.max(high, event.id), 0);
}

/**
 * The events with an id from `min` to `max`, ascending. The window holds at most `max - min
 * + 1` ids, so one page of that size is all of it.
 */
export async function readEventWindow(
  r: AccessReader,
  min: number,
  max: number,
): Promise<EngineEventRead[]> {
  if (max < min) return [];
  const size = max - min + 1;
  if (size > 500) throw new ReadError('engine_error');
  const body = await r.json(
    'events',
    {},
    { minEventId: String(min), maxEventId: String(max), limit: String(size) },
  );
  return items(body, 'event')
    .flatMap(eventOf)
    .filter((event) => event.id >= min && event.id <= max)
    .sort((a, b) => a.id - b.id);
}

/** A time as the engine's query takes it: `2026-12-21T20:07:40.000+0000`. */
const mirthTime = (at: number): string => new Date(at).toISOString().replace('Z', '+0000');

/**
 * M20: the engine's events whose name holds `name` (one of the two fixed values the
 * allow-list takes) since `since`, newest first, at most `pages` pages of 500. The caller
 * keeps only exact names: the engine matches a part of the name.
 */
export async function readLifecycleBacklog(
  r: AccessReader,
  name: string,
  since: number,
  pages: number,
): Promise<EngineEventRead[]> {
  const found: EngineEventRead[] = [];
  let below: number | undefined;
  for (let page = 0; page < pages; page++) {
    const body = await r.json(
      'lifecycleEvents',
      {},
      {
        name,
        startDate: mirthTime(since),
        limit: '500',
        ...(below === undefined ? {} : { maxEventId: String(below) }),
      },
    );
    const raw = items(body, 'event');
    const events = raw.flatMap(eventOf);
    found.push(...events);
    const lowest = events.reduce((low, event) => Math.min(low, event.id), Infinity);
    if (raw.length < 500 || !Number.isFinite(lowest) || lowest <= 1) break;
    below = lowest - 1;
  }
  return found;
}

export interface PrunerSettingsRead {
  enabled: boolean | null;
  prune_events: boolean | null;
  max_event_age_days: number | null;
  archive_enabled: boolean | null;
}

/** A property's value as text: the engine writes "true" and "30" as a JSON boolean and number. */
const scalar = (value: unknown): string | null =>
  typeof value === 'boolean' ? String(value) : str(value, 64);

/**
 * One property of a Java Properties answer: `{properties:{property:{"@name","$"}}}`, the
 * property bare or in a list. Undefined when the answer does not name the key at all; null
 * when it names the key with no value (a setting left empty).
 */
function property(body: unknown, key: string): string | null | undefined {
  const outer = obj(body);
  const inner = isObj(outer.properties) ? outer.properties : outer;
  for (const raw of list(inner.property)) {
    const entry = obj(raw);
    if (entry['@name'] === key) return scalar(entry.$);
  }
  return key in inner && !isObj(inner[key]) ? scalar(inner[key]) : undefined;
}

/**
 * The data pruner's four settings, one call per key. Null when the engine answers none of
 * them (the extension is absent, or the account may not read it).
 */
export async function readPrunerSettings(r: AccessReader): Promise<PrunerSettingsRead | null> {
  const ask = async (key: string): Promise<string | null | undefined> => {
    try {
      return property(await r.json('prunerSettings', {}, { propertyKeys: key }), key);
    } catch (error) {
      if (error instanceof ReadError) return undefined;
      throw error;
    }
  };
  const enabled = await ask('enabled');
  // The on/off setting is not in the answer at all: the settings are not readable here.
  if (enabled === undefined) return null;
  const age = int((await ask('maxEventAge')) ?? '');
  return {
    enabled: bool(enabled),
    prune_events: bool(await ask('pruneEvents')),
    max_event_age_days: age === null || age < 0 ? null : age,
    archive_enabled: bool(await ask('archiveEnabled')),
  };
}
