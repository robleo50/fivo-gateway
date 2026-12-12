/**
 * M13 CC4 (docs/design/m13-compliance-evidence.md, "CC4 engine access audit (0063)"): the
 * gateway's `access` pass and its frame.
 *
 * Who, what, when and outcome only. A user is its engine id, user name, first and last name,
 * role text and last login: never an e-mail address, a phone number or anything of a
 * password. An event is its id, time, level, a fixed action code, outcome, user id, IP
 * address and channel id: never its attributes map (a search filter there can hold patient
 * data) and never its name. The schemas are strict, so a field that is not named here cannot
 * ride along.
 */
import { z } from 'zod';

/** The fixed action codes. Anything the mapping does not know is `other`. */
export const ACCESS_ACTIONS = [
  'login',
  'login_failed',
  'logout',
  'session_timeout',
  'user_changed',
  'channel_deployed',
  'channel_changed',
  'channel_removed',
  'message_viewed',
  'message_searched',
  'message_exported',
  'message_reprocessed',
  'message_removed',
  'settings_changed',
  'other',
] as const;
export type AccessAction = (typeof ACCESS_ACTIONS)[number];

/** The actions that read, move or remove messages: the message-access part of the audit. */
export const MESSAGE_ACCESS_ACTIONS: readonly AccessAction[] = [
  'message_viewed',
  'message_searched',
  'message_exported',
  'message_reprocessed',
  'message_removed',
];

/**
 * Mirth Connect 4.5.2 event names to action codes. An engine event's name is the `display`
 * text of the operation's `@MirthOperation` annotation; the names below are from the 4.5.2
 * source (tag 4.5.2 of nextgenhealthcare/connect), under
 * server/src/com/mirth/connect/client/core/api/servlets/, with the line of each annotation:
 *
 *   UserServletInterface.java           63 Login, 72 Logout, 78 Logged out due to inactivity,
 *                                       84 Create new user, 127 Update user, 156 Update a
 *                                       user's password, 165 Remove user
 *   EngineServletInterface.java         46 Redeploy all channels, 53 Deploy channels,
 *                                       81 Undeploy channels
 *   ChannelServletInterface.java        60 Create channel, 193 Set channel enabled flag,
 *                                       214 Set channel initial state, 238 Update channel,
 *                                       255 Remove channel, 263 Remove channels
 *   MessageServletInterface.java        108 Get message content, 137 Get attachment,
 *                                       178 Get messages by page limit, 251 Get search results
 *                                       count, 313 Reprocess messages, 389 Remove messages,
 *                                       447 Remove message, 458 Remove all messages,
 *                                       522 Export message, 591 Export Attachment,
 *                                       605 Accessed PHI, 613 Queried PHI, 620 Export all
 *                                       messages, 627 Successfully exported messages
 *   ConfigurationServletInterface.java  151 Set server configuration, 185 Set server settings,
 *                                       282 Set global scripts, 302 Set configuration map,
 *                                       322 Update database drivers, 352 Set resources,
 *                                       378 Set channel dependencies, 398 Set channel
 *                                       metadata, 428 Update channel tags
 *   ExtensionServletInterface.java      139 Set plugin properties
 *
 * A failed login is the event `Login` with outcome FAILURE (ServerEvent.Outcome, line 38 of
 * server/src/com/mirth/connect/model/ServerEvent.java). Names are compared in lower case.
 */
const ACTION_BY_NAME: Readonly<Record<string, AccessAction>> = {
  login: 'login',
  logout: 'logout',
  'logged out due to inactivity': 'session_timeout',
  'create new user': 'user_changed',
  'update user': 'user_changed',
  "update a user's password": 'user_changed',
  'remove user': 'user_changed',
  'redeploy all channels': 'channel_deployed',
  'deploy channels': 'channel_deployed',
  'undeploy channels': 'channel_deployed',
  'create channel': 'channel_changed',
  'update channel': 'channel_changed',
  'set channel enabled flag': 'channel_changed',
  'set channel initial state': 'channel_changed',
  'remove channel': 'channel_removed',
  'remove channels': 'channel_removed',
  'get message content': 'message_viewed',
  'get attachment': 'message_viewed',
  'accessed phi': 'message_viewed',
  'get messages by page limit': 'message_searched',
  'get search results count': 'message_searched',
  'queried phi': 'message_searched',
  'export message': 'message_exported',
  'export attachment': 'message_exported',
  'export all messages': 'message_exported',
  'successfully exported messages': 'message_exported',
  'reprocess messages': 'message_reprocessed',
  'remove messages': 'message_removed',
  'remove message': 'message_removed',
  'remove all messages': 'message_removed',
  'set server configuration': 'settings_changed',
  'set server settings': 'settings_changed',
  'set global scripts': 'settings_changed',
  'set configuration map': 'settings_changed',
  'update database drivers': 'settings_changed',
  'set resources': 'settings_changed',
  'set channel dependencies': 'settings_changed',
  'set channel metadata': 'settings_changed',
  'update channel tags': 'settings_changed',
  'set plugin properties': 'settings_changed',
};

/** The action code of an engine event name and outcome. */
export function accessActionOf(name: string, outcome: 'success' | 'failure'): AccessAction {
  const action = Object.hasOwn(ACTION_BY_NAME, name.trim().toLowerCase())
    ? (ACTION_BY_NAME[name.trim().toLowerCase()] as AccessAction)
    : 'other';
  return action === 'login' && outcome === 'failure' ? 'login_failed' : action;
}

/** The pass runs this often per engine. */
export const ACCESS_INTERVAL_MS = 5 * 60 * 1000;
/** Events are read in windows of this many event ids, at most this many windows a pass. */
export const ACCESS_PAGE = 500;
export const ACCESS_MAX_WINDOWS = 10;
export const ACCESS_EVENTS_MAX = ACCESS_PAGE * ACCESS_MAX_WINDOWS;
/** A first pass starts this many event ids below the engine's newest event. */
export const ACCESS_FIRST_BACKLOG = ACCESS_EVENTS_MAX;
export const ACCESS_USERS_MAX = 1000;
export const ACCESS_ROLE_MAX = 64;

const time = z.number().int().nonnegative();
const eventId = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const name = z.string().max(255).nullable();

export const accessUserSchema = z.strictObject({
  mirth_user_id: z.number().int().min(0).max(2_147_483_647),
  username: z.string().min(1).max(255),
  first_name: name,
  last_name: name,
  /** The engine's role text, else its organization text. */
  role_text: z.string().max(ACCESS_ROLE_MAX).nullable(),
  last_login_at: time.nullable(),
  /** The account this gateway signs in with. */
  is_gateway_account: z.boolean(),
});
export type AccessUser = z.infer<typeof accessUserSchema>;

export const ACCESS_LEVELS = ['information', 'warning', 'error'] as const;
export const ACCESS_OUTCOMES = ['success', 'failure'] as const;

export const accessEventSchema = z.strictObject({
  id: eventId.min(1),
  at: time,
  level: z.enum(ACCESS_LEVELS),
  action: z.enum(ACCESS_ACTIONS),
  outcome: z.enum(ACCESS_OUTCOMES),
  user_id: z.number().int().min(0).max(2_147_483_647).nullable(),
  /** An IPv4 or IPv6 address: digits, hex letters, dots and colons only. */
  ip_address: z
    .string()
    .regex(/^[0-9A-Fa-f:.%]{1,64}$/)
    .nullable(),
  /** The engine's own channel id, where the event names one. */
  channel_id: z
    .string()
    .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
    .nullable(),
});
export type AccessEvent = z.infer<typeof accessEventSchema>;

/** The gateway account's own events of one UTC day and action. */
export const accessOwnCountSchema = z.strictObject({
  day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  action: z.enum(ACCESS_ACTIONS),
  events: z.number().int().min(1).max(1_000_000),
  failures: z.number().int().min(0).max(1_000_000),
});
export type AccessOwnCount = z.infer<typeof accessOwnCountSchema>;

/** The data pruner's saved settings. A value the engine did not answer is null. */
export const accessPrunerSchema = z.strictObject({
  enabled: z.boolean().nullable(),
  prune_events: z.boolean().nullable(),
  max_event_age_days: z.number().int().min(0).max(1_000_000).nullable(),
  archive_enabled: z.boolean().nullable(),
});
export type AccessPruner = z.infer<typeof accessPrunerSchema>;

/** Why a pass is not complete. Fixed words, never an error message. */
export const ACCESS_ERROR_CODES = ['users_failed', 'events_failed', 'behind'] as const;
export type AccessErrorCode = (typeof ACCESS_ERROR_CODES)[number];

export const accessPassSchema = z
  .strictObject({
    engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
    taken_at: time,
    /** False when a read failed or the cursor is still behind the engine's newest event. */
    complete: z.boolean(),
    error_code: z.enum(ACCESS_ERROR_CODES).nullable(),
    /** The whole user list, or null when it was not read: the hub then removes no user. */
    users: z.array(accessUserSchema).max(ACCESS_USERS_MAX).nullable(),
    /** Events of every account but the gateway's own, by id. */
    events: z.array(accessEventSchema).max(ACCESS_EVENTS_MAX),
    /** The gateway account's own events, counted. */
    own_counts: z.array(accessOwnCountSchema).max(2000),
    /** Null when the engine did not answer the pruner's settings. */
    pruner: accessPrunerSchema.nullable(),
    /**
     * The cursor: the highest event id read before this pass (`cursor_sent`), after it
     * (`cursor_reached`), and the engine's newest event id when the pass began (`head`). A
     * `cursor_sent` above what the hub last stored is a gap.
     */
    cursor_sent: eventId,
    cursor_reached: eventId,
    head: eventId,
  })
  .refine((p) => p.cursor_reached >= p.cursor_sent, { path: ['cursor_reached'] })
  .refine((p) => p.complete === (p.error_code === null), { path: ['error_code'] })
  .refine((p) => p.events.every((e) => e.id > p.cursor_sent && e.id <= p.cursor_reached), {
    path: ['events'],
  });
export type AccessPass = z.infer<typeof accessPassSchema>;

/**
 * The `access` frame, cut like `tls_probes`: the pass is one JSON text in parts of at most
 * ACCESS_PART_CHARS characters; the hub joins the parts of a pass in order and checks the
 * whole against `accessPassSchema`.
 */
export const ACCESS_PART_CHARS = 128 * 1024;
export const ACCESS_MAX_PARTS = 16;

export const accessPayloadSchema = z
  .strictObject({
    engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
    /** Grows with every access pass of an engine on a gateway. */
    pass: z.number().int().nonnegative(),
    /** The same word as in the pass itself, readable before the parts are joined. */
    complete: z.boolean(),
    /** 1 to `parts`. */
    part: z.number().int().min(1).max(ACCESS_MAX_PARTS),
    parts: z.number().int().min(1).max(ACCESS_MAX_PARTS),
    data: z.string().min(1).max(ACCESS_PART_CHARS),
  })
  .refine((frame) => frame.part <= frame.parts, { path: ['part'] });
export type AccessPayload = z.infer<typeof accessPayloadSchema>;

/** Checks the pass and cuts it into frames. Throws on a pass the schema refuses. */
export function splitAccess(pass: AccessPass, passId: number): AccessPayload[] {
  const text = JSON.stringify(accessPassSchema.parse(pass));
  const parts = Math.max(1, Math.ceil(text.length / ACCESS_PART_CHARS));
  if (parts > ACCESS_MAX_PARTS) throw new Error('the access pass is too large to send');
  const frames: AccessPayload[] = [];
  for (let part = 1; part <= parts; part++) {
    frames.push({
      engine_id: pass.engine_id,
      pass: passId,
      complete: pass.complete,
      part,
      parts,
      data: text.slice((part - 1) * ACCESS_PART_CHARS, part * ACCESS_PART_CHARS),
    });
  }
  return frames;
}

/** The pass from its parts in order, or undefined when they do not check. */
export function joinAccess(parts: readonly string[]): AccessPass | undefined {
  let body: unknown;
  try {
    body = JSON.parse(parts.join(''));
  } catch {
    return undefined;
  }
  const parsed = accessPassSchema.safeParse(body);
  return parsed.success ? parsed.data : undefined;
}

/** The hub's answer code for a pass it did not store (sent as `error` with the engine id). */
export const ACCESS_REJECTED = 'access_rejected';

/** The organization's audit retention until CC6 (M14) makes it a setting: six years. */
export const AUDIT_RETENTION_DAYS_DEFAULT = 2190;
