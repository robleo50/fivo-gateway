// M20 U7b: the message writes of OIE's message browser, for people only (D-155, D-172,
// D-177): reprocess one message or the filtered result, send a message to a channel, remove
// one message, the filtered result or every message of a channel.
//
// A message write is a signed command with a fresh id and a deadline that has NO row in
// `commands`: like a content read it rides the gateway's live link once and is never stored,
// so the text of a sent message is in transit only (never in commands.args, a log, an error,
// a LISTEN payload or an audit row). It is sent once and never repeated: an answer that does
// not arrive is "not known whether it was done".
//
// Each command names fixed engine calls (packages/engine-connector message-writes.ts); none
// relays a path or a query from the caller (D-172).
import { z } from 'zod';

/** The gateway feature of these commands (gateway-labels.ts). */
export const MESSAGE_WRITES_FEATURE = 'message_writes' as const;

/**
 * M20 U7c: the gateway feature of `messages.import` (gateway-labels.ts). A
 * gateway without it never gets an import.
 */
export const MESSAGE_IMPORT_FEATURE = 'message_import' as const;

export const MESSAGE_WRITE_COMMANDS = [
  'messages.plan',
  'messages.reprocess',
  'messages.remove',
  'messages.remove_all',
  'messages.send',
  'messages.import',
] as const;
export type MessageWriteCommand = (typeof MESSAGE_WRITE_COMMANDS)[number];
export const isMessageWriteCommand = (tool: string): tool is MessageWriteCommand =>
  (MESSAGE_WRITE_COMMANDS as readonly string[]).includes(tool);

/** What a person asks for, as OIE's task pane names it. */
export const MESSAGE_WRITE_ACTIONS = [
  'reprocess',
  'reprocess_results',
  'send',
  'remove',
  'remove_results',
  'remove_all',
] as const;
export type MessageWriteAction = (typeof MESSAGE_WRITE_ACTIONS)[number];

export const MESSAGE_WRITE_LIMITS = {
  /**
   * The most messages one filtered reprocess or remove may touch. 1,000: a reprocess can send
   * every one of them out again to the channel's destinations, and a remove cannot be undone,
   * so one mistaken click stays bounded; ten pages of the browser at its largest page size.
   * Above it the write is refused with a sentence and the person narrows the search.
   */
  maxBulk: 1000,
  /**
   * The largest text of a sent message, in UTF-8 bytes. 256 KiB: the people's routes take a
   * JSON body of at most 1 MiB, and JSON escaping can more than double a text.
   */
  maxSendBytes: 256 * 1024,
  /** The most destinations a write may name. */
  maxDestinations: 64,
  /**
   * M20 U7c. The most messages one import may hold. 50: an import is confirmed once and its
   * messages go to the engine one by one, each waiting for its own answer, inside one request.
   */
  maxImportMessages: 50,
  /**
   * The largest one imported message, in UTF-8 bytes. 256 KiB, as a sent text: its signed
   * frame stays far below the gateway's 4 MiB frame even when JSON escaping grows it.
   */
  maxImportMessageBytes: 256 * 1024,
  /** The most bytes all messages of one import may have together. 1 MiB. */
  maxImportTotalBytes: 1024 * 1024,
} as const;

const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
const messageId = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER);
const metaDataId = z.number().int().min(0).max(2_147_483_647);
/** A destination: never the source connector (0). */
const destinationId = z.number().int().min(1).max(2_147_483_647);
const isoTime = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/);
const STATUSES = [
  'RECEIVED',
  'FILTERED',
  'TRANSFORMED',
  'SENT',
  'QUEUED',
  'ERROR',
  'PENDING',
] as const;
const destinations = z
  .array(destinationId)
  .min(1)
  .max(MESSAGE_WRITE_LIMITS.maxDestinations)
  .refine((ids) => new Set(ids).size === ids.length, { message: 'each destination once' });
const count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

/**
 * True for a text the engine can take unchanged: well-formed Unicode (no lone surrogate,
 * which UTF-8 cannot carry and which would arrive as U+FFFD) and no NUL. Anything else is
 * refused rather than damaged.
 */
export function isSendableText(text: string): boolean {
  if (text.length === 0 || text.includes('\u0000')) return false;
  for (let at = 0; at < text.length; at += 1) {
    const unit = text.charCodeAt(at);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(at + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      at += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

const utf8Length = (text: string): number => new TextEncoder().encode(text).length;
const sendText = z
  .string()
  .min(1)
  .refine(isSendableText, { message: 'not sendable' })
  .refine((text) => utf8Length(text) <= MESSAGE_WRITE_LIMITS.maxSendBytes, {
    message: 'too large',
  });

/**
 * M20 U7c: why an imported message is refused before anything is sent, or null. The content
 * is untrusted XML and Fivo relays it without reading it: this is a check of its text, never
 * a parse (the gateway parses it for well-formedness, engine-connector message-import-xml.ts).
 *
 * - `import_doctype`: a DOCTYPE or any markup declaration (`<!ENTITY`, `<!ELEMENT`,
 *   `<!ATTLIST`, `<!NOTATION`), so no entity and no external reference can exist. An engine's
 *   export writes every `<` of a value as `&lt;`, so this never refuses a real export;
 * - `import_wrong_root`: not exactly one `<message>` ... `</message>` block;
 * - `import_not_carried`: a text the engine would not hold unchanged: a lone surrogate or a
 *   NUL, a bare carriage return (the engine's XML reader drops it; an export writes `&#xd;`),
 *   a character reference above U+FFFF (the engine reads it wrongly), or a processing
 *   instruction;
 * - `import_over_limit`: more bytes than one message may have.
 */
export type MessageImportProblem =
  'import_doctype' | 'import_wrong_root' | 'import_not_carried' | 'import_over_limit';
export function messageImportProblem(xml: string): MessageImportProblem | null {
  if (/<!(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)/i.test(xml)) return 'import_doctype';
  if (!xml.startsWith('<message>') || !xml.endsWith('</message>')) return 'import_wrong_root';
  if (!isSendableText(xml) || xml.includes('\r') || xml.includes('<?')) {
    return 'import_not_carried';
  }
  for (const found of xml.matchAll(/&#(?:x([0-9a-fA-F]+)|([0-9]+));/g)) {
    const hex = found[1];
    const value = hex !== undefined ? Number.parseInt(hex, 16) : Number(found[2]);
    if (!(value <= 0xffff)) return 'import_not_carried';
  }
  if (utf8Length(xml) > MESSAGE_WRITE_LIMITS.maxImportMessageBytes) return 'import_over_limit';
  return null;
}
const importXml = z
  .string()
  .min(1)
  .refine((xml) => messageImportProblem(xml) === null, { message: 'not importable' });

/**
 * The filter of a bulk write: the system fields of the message list, and nothing else. A
 * content search has no field here, so a bulk write never carries a search text.
 */
export const messageWriteFilterArgsSchema = z
  .strictObject({
    status: z.enum(STATUSES).optional(),
    meta_data_id: metaDataId.optional(),
    received_from: isoTime.optional(),
    received_to: isoTime.optional(),
    min_message_id: messageId.optional(),
    max_message_id: messageId.optional(),
  })
  // An empty filter would be every message of the channel: that is remove all, never this.
  .refine((filter) => Object.values(filter).some((value) => value !== undefined), {
    message: 'at least one filter field',
  });
export type MessageWriteFilterArgs = z.infer<typeof messageWriteFilterArgsSchema>;

/** One message, or the filtered result with the count the person confirmed: never both. */
const oneOrFiltered = (args: {
  message_id?: number | undefined;
  filter?: unknown;
  expected_count?: number | undefined;
}): boolean =>
  args.message_id !== undefined
    ? args.filter === undefined && args.expected_count === undefined
    : args.filter !== undefined && args.expected_count !== undefined;

/** The arguments of each command, as the signed frame carries them. Strict. */
export const messageWriteArgsSchemas = {
  /** What a write would touch: the count of the filter (when asked) and the destinations. */
  'messages.plan': z.strictObject({
    channel_id: uuid,
    filter: messageWriteFilterArgsSchema.optional(),
    count: z.boolean(),
  }),
  'messages.reprocess': z
    .strictObject({
      channel_id: uuid,
      message_id: messageId.optional(),
      filter: messageWriteFilterArgsSchema.optional(),
      expected_count: count.max(MESSAGE_WRITE_LIMITS.maxBulk).optional(),
      /** OIE's "Overwrite existing messages and update statistics". */
      replace: z.boolean(),
      /** The destinations to reprocess through; absent: all of them. */
      destinations: destinations.optional(),
    })
    .refine(oneOrFiltered, { message: 'one message or a filter with its count' }),
  'messages.remove': z
    .strictObject({
      channel_id: uuid,
      message_id: messageId.optional(),
      filter: messageWriteFilterArgsSchema.optional(),
      expected_count: count.max(MESSAGE_WRITE_LIMITS.maxBulk).optional(),
    })
    .refine(oneOrFiltered, { message: 'one message or a filter with its count' }),
  'messages.remove_all': z.strictObject({
    channel_id: uuid,
    /** OIE's "Include selected channels that are not stopped". */
    restart_running: z.boolean(),
    /** OIE's "Clear statistics for affected channels". */
    clear_statistics: z.boolean(),
  }),
  'messages.send': z.strictObject({
    channel_id: uuid,
    /** The message. In the signed frame only: never stored, never logged. */
    text: sendText,
    destinations: destinations.optional(),
  }),
  /**
   * M20 U7c: one message of a confirmed import, as an engine exported it. In the signed frame
   * only: never stored, never logged. No path and no file name: never the engine's own
   * import from a path on its server.
   */
  'messages.import': z.strictObject({ channel_id: uuid, xml: importXml }),
} as const satisfies Record<MessageWriteCommand, z.ZodType>;

/** The answers. Strict: a field not named here cannot reach the hub. Never content. */
export const messageWriteResultSchemas = {
  'messages.plan': z.strictObject({
    count: count.nullable(),
    deployed: z.boolean(),
    destinations: z
      .array(z.strictObject({ meta_data_id: destinationId, name: z.string().max(255) }))
      .max(1000),
  }),
  'messages.reprocess': z.strictObject({ count }),
  'messages.remove': z.strictObject({ count }),
  'messages.remove_all': z.strictObject({ remaining: count.nullable() }),
  'messages.send': z.strictObject({ message_id: messageId.nullable() }),
  /** The engine answers an import with nothing: it names no new id. */
  'messages.import': z.strictObject({}),
} as const satisfies Record<MessageWriteCommand, z.ZodType>;

/** Fixed codes of a write that was refused or failed on the gateway. */
export const MESSAGE_WRITE_CODES = [
  'count_moved',
  'over_limit',
  'unknown_destination',
  'not_deployed',
  'text_not_sendable',
  'writes_not_enabled',
  'import_doctype',
  'import_wrong_root',
  'import_not_carried',
  'import_over_limit',
  'import_not_xml',
] as const;

// ---------------------------------------------------------------------------------------
// The people's routes (apps/api message-write-routes.ts).
// ---------------------------------------------------------------------------------------

export const MessageWriteFilterSchema = z
  .strictObject({
    status: z.enum(STATUSES).optional(),
    metaDataId: metaDataId.optional(),
    receivedFrom: isoTime.optional(),
    receivedTo: isoTime.optional(),
    minMessageId: messageId.optional(),
    maxMessageId: messageId.optional(),
  })
  .refine((filter) => Object.values(filter).some((value) => value !== undefined), {
    message: 'at least one filter field',
  });
export type MessageWriteFilter = z.infer<typeof MessageWriteFilterSchema>;

const planFields = {
  action: z.enum(MESSAGE_WRITE_ACTIONS),
  messageId: messageId.optional(),
  filter: MessageWriteFilterSchema.optional(),
  replace: z.boolean().optional(),
  destinations: destinations.optional(),
  text: z.string().optional(),
  restartRunning: z.boolean().optional(),
  clearStatistics: z.boolean().optional(),
};

/** What must and must not come with each action. */
const fits = (body: {
  action: MessageWriteAction;
  messageId?: number | undefined;
  filter?: unknown;
  replace?: boolean | undefined;
  destinations?: unknown;
  text?: string | undefined;
  restartRunning?: boolean | undefined;
  clearStatistics?: boolean | undefined;
}): boolean => {
  const one = body.action === 'reprocess' || body.action === 'remove';
  const bulk = body.action === 'reprocess_results' || body.action === 'remove_results';
  const reprocess = body.action === 'reprocess' || body.action === 'reprocess_results';
  if ((body.messageId !== undefined) !== one) return false;
  if ((body.filter !== undefined) !== bulk) return false;
  if ((body.replace !== undefined) !== reprocess) return false;
  if (body.destinations !== undefined && !reprocess && body.action !== 'send') return false;
  if ((body.text !== undefined) !== (body.action === 'send')) return false;
  const all = body.action === 'remove_all';
  if ((body.restartRunning !== undefined) !== all) return false;
  if ((body.clearStatistics !== undefined) !== all) return false;
  return true;
};

export const MessageWritePlanBodySchema = z
  .strictObject(planFields)
  .refine(fits, { message: 'fields do not fit the action' });
export type MessageWritePlanBody = z.infer<typeof MessageWritePlanBodySchema>;

export const MessageWriteBodySchema = z
  .strictObject({
    ...planFields,
    /** The plan's digest: the write is exactly what the plan described. */
    digest: z.string().regex(/^[0-9a-f]{64}$/),
    /** A bulk write: the count the plan stated. */
    count: count.optional(),
    /** Remove all: the channel's name, typed. */
    channelName: z.string().max(255).optional(),
  })
  .refine(fits, { message: 'fields do not fit the action' });
export type MessageWriteBody = z.infer<typeof MessageWriteBodySchema>;

export const MessageWriteParamsSchema = z.strictObject({
  orgId: uuid,
  engineId: uuid,
  channelId: uuid,
});

export interface MessageWritePlanResponse {
  action: MessageWriteAction;
  channel: { id: string; name: string };
  /** How many messages the write would touch; null when the engine gave no count. */
  count: number | null;
  /** The most a bulk write may touch. */
  limit: number;
  overLimit: boolean;
  deployed: boolean;
  /** The channel's destinations, as the engine names them now. */
  destinations: { metaDataId: number; name: string }[];
  /** The destinations the write would go through; null: all of them. */
  chosenDestinations: number[] | null;
  replace: boolean | null;
  /** True for a remove: Fivo has no backup of messages. */
  cannotBeUndone: boolean;
  /** Absent when the write would be refused (over the limit, or nothing to do). */
  digest: string | null;
}

/** What the buttons may offer on an engine: null, or the code of why not. */
export interface MessageWriteAccessResponse {
  /** Reprocess and remove. */
  write: string | null;
  /** Send: the same, and a named content viewer. */
  send: string | null;
  /** M20 U7c, Import Messages: as a send, and a gateway that knows `messages.import`. */
  import: string | null;
}

// ---------------------------------------------------------------------------------------
// M20 U7c: Import Messages (apps/api message-import-routes.ts). The plan and the import both
// carry every message: nothing is stored between the two calls, and the import must give the
// plan's digest again.
// ---------------------------------------------------------------------------------------

const importMessages = z
  .array(z.string().min(1))
  .min(1)
  // The limits are checked by the route, which answers them with their own sentence.
  .max(10 * MESSAGE_WRITE_LIMITS.maxImportMessages);
export const MessageImportPlanBodySchema = z.strictObject({ messages: importMessages });
export const MessageImportBodySchema = z.strictObject({
  messages: importMessages,
  digest: z.string().regex(/^[0-9a-f]{64}$/),
});

export interface MessageImportPlanResponse {
  action: 'import';
  channel: { id: string; name: string };
  /** How many messages would be added. */
  count: number;
  /** The UTF-8 bytes of all of them together. */
  totalBytes: number;
  /** A keyed hash of all the content, in order: what the audit rows name. Never content. */
  contentHash: string;
  limits: { messages: number; messageBytes: number; totalBytes: number };
  deployed: boolean;
  /** Always true: Fivo cannot take an import back; the messages can only be removed. */
  cannotBeTakenBack: true;
  digest: string;
}

export interface MessageImportResponse {
  action: 'import';
  /**
   * `unknown`: the answer for one message did not arrive; nothing was sent after it.
   * `out_of_time`: the import's time ran out before the next message; every end so far is
   * known and the rest was not sent, so the rest can be imported again.
   */
  status: 'done' | 'unknown' | 'out_of_time';
  count: number;
  imported: number;
  /** Refused or failed before the engine was asked: certainly not imported. */
  failed: number;
  /** The message (1 is the first) whose end is not known; null when every end is known. */
  unknownAt: number | null;
  /** Messages after the unknown one, or after the time ran out: never sent. */
  notSent: number;
}

/**
 * The largest body of the two import routes, in bytes: the messages may be several times
 * their own size once JSON has escaped them. The web app's nginx allows at least this much on
 * these two routes (apps/web/nginx.conf.template).
 */
export const MESSAGE_IMPORT_BODY_BYTES = 3 * MESSAGE_WRITE_LIMITS.maxImportTotalBytes + 65_536;
/**
 * How long one import may go on sending messages, in milliseconds. Checked before each
 * message: when it has run out the import stops, every end so far is known and the rest is
 * "not sent". 70 s, so that the budget, one full wait for a message's answer (30 s) and a
 * margin stay below the 120 s after which the web app's nginx closes a request.
 */
export const MESSAGE_IMPORT_BUDGET_MS = 70_000;

/** The sentence every import shows before it is confirmed. */
export const MESSAGE_IMPORT_WARNING =
  'Imported messages are added to the channel. Fivo cannot take an import back: the messages can only be removed.';

export interface MessageWriteResponse {
  action: MessageWriteAction;
  commandId: string;
  /** `unknown`: the answer did not arrive; it is not known whether the write was done. */
  status: 'done' | 'unknown';
  count?: number;
  remaining?: number | null;
  messageId?: number | null;
}

/** The sentences the screens show for a write that was not made. */
export const MESSAGE_WRITE_SENTENCES: Readonly<Record<string, string>> = {
  gateway_too_old: "This engine's gateway is too old to change messages.",
  not_a_test_engine: 'Messages can be changed only on a test engine.',
  off_for_engine: 'Message content is off for this engine.',
  controls_disabled: 'Channel controls are off for this engine.',
  not_a_viewer: 'Only a named content viewer can send a message.',
  role: 'Only an admin or approver can change messages.',
  retired: 'This engine is retired.',
  plan_moved: 'This is no longer what was confirmed. Read the list again.',
  count_moved: 'The number of messages changed. Read the list again and confirm the new number.',
  over_limit: `More than ${MESSAGE_WRITE_LIMITS.maxBulk.toLocaleString('en-US')} messages match. Narrow the search.`,
  nothing_to_do: 'No message matches.',
  name_mismatch: "The name typed is not the channel's name.",
  unknown_destination: 'A chosen destination is not on this channel any more.',
  not_deployed: 'This channel is not deployed.',
  text_not_sendable: 'This text cannot be sent unchanged, so it was not sent.',
  search_key_missing: 'The server has no key for the audit hash, so nothing was sent.',
  import_doctype:
    'A message has a DOCTYPE or an entity declaration. Fivo does not import it. Nothing was imported.',
  import_wrong_root: 'This is not a message an engine exported. Nothing was imported.',
  import_not_xml: 'A message is not well-formed XML. Nothing was imported.',
  import_not_carried:
    'A message has a text the engine would not keep unchanged (a bare carriage return, a character reference above U+FFFF or a broken character). Nothing was imported.',
  import_over_limit: `One import takes at most ${MESSAGE_WRITE_LIMITS.maxImportMessages} messages, ${MESSAGE_WRITE_LIMITS.maxImportMessageBytes / 1024} KiB each and ${MESSAGE_WRITE_LIMITS.maxImportTotalBytes / 1024} KiB together. Import fewer messages at a time.`,
  not_connected: "This engine's gateway is not connected.",
  unknown:
    'No answer arrived. It is not known whether it was done. Read the list again before trying anything else.',
};

/** The sentence every remove shows before it is confirmed. */
export const MESSAGE_REMOVE_WARNING =
  'Removed messages cannot be brought back: Fivo has no backup of messages.';
/** The sentence every reprocess shows before it is confirmed. */
export const MESSAGE_REPROCESS_WARNING =
  "Reprocessed messages may go out again to the channel's destinations.";
