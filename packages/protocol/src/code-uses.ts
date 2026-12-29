/**
 * M35 O2 (openspec/changes/topology-script-reader): the `code_uses` frame, gateway to hub.
 *
 * What the code of a channel version reads and writes, as the gateway's script reader found it:
 * the place in the channel, the kind of use, the operation, the parts of an address, the names
 * of tables, and how sure it is. Never a script, a statement, a literal, a comment, a user name, a
 * password or a connection parameter: each text below is an address or a name with a pattern and
 * a length, and each word is one of a fixed list. A value that does not fit is dropped and
 * counted by the gateway, never cut.
 *
 * The lists of words are the reader's (`@fivo/engine-connector/code`); a test keeps them equal
 * (packages/domain/test/code-uses.test.ts).
 *
 * Off unless the signed config turns `code_uses` on for the engine (messages.ts).
 */
import { z } from 'zod';

export const CODE_SCRIPT_KINDS = [
  'deploy',
  'undeploy',
  'preprocessor',
  'postprocessor',
  'attachment',
  'batch',
  'global_deploy',
  'global_undeploy',
  'global_preprocessor',
  'global_postprocessor',
  'filter',
  'transformer',
  'response_transformer',
  'connector_script',
  'after_script',
  'statement',
  'after_statement',
] as const;
export const CODE_USE_KINDS = ['database', 'web', 'file', 'mail', 'network', 'channel'] as const;
export const CODE_OPERATIONS = ['read', 'write', 'delete', 'send', 'call', 'not_known'] as const;
export const CODE_NOT_KNOWN_REASONS = [
  'built_at_run_time',
  'variable_not_found',
  'not_read',
  'not_shown',
] as const;
export const CODE_NOT_READ_REASONS = [
  'too_large',
  'not_readable',
  'code_at_run_time',
  'function_not_found',
  'unknown_library',
  'unknown_class',
  'starts_a_program',
  'outside_file',
  'unknown_step',
] as const;
export const CODE_SCRIPT_STATES = ['uses', 'no_use', 'not_read'] as const;
export const CODE_SURE = ['found', 'likely', 'not_known'] as const;
/** Why the code of a whole channel was not read by the gateway. */
export const CODE_CHANNEL_FAILURES = [
  /** The engine did not answer, or refused. */
  'engine_error',
  /** The engine's answer is no definition the gateway can read. */
  'bad_answer',
  'too_large',
  /** The code templates or the global scripts of the engine could not be read. */
  'shared_code',
] as const;
export type CodeChannelFailure = (typeof CODE_CHANNEL_FAILURES)[number];

/**
 * What Fivo says of scripts while the reader is not released, wherever it says something: the
 * map, the channel page, the evidence pack and the tools. One wording, here.
 */
export const SCRIPTS_NOT_READ_YET = 'Fivo does not read what scripts send or receive yet.';

/**
 * What the mark "links may be incomplete" (`linksMayBeIncomplete`) covers and what it cannot
 * see, said wherever the mark or its count is explained. One wording, here. A channel without
 * the mark is "not marked": never "no", never "complete".
 */
export const LINKS_MARK_NOTE =
  'Fivo marks a channel when it has a JavaScript connector, a step or rule that is or may hold ' +
  'a script, or an address or a target that Fivo does not know. Fivo does not see the other ' +
  'scripts of a channel (for example preprocessor and postprocessor) or the global scripts, so ' +
  'a channel without the mark may have more links too.';
/** The mark of one channel, in a table. */
export const linksMarkWord = (isMarked: boolean): string => (isMarked ? 'marked' : 'not marked');
/** A number of marked channels, never a bare 0. */
export const linksMarkCount = (marked: number, channels: number): string =>
  `${marked} of ${channels} ${channels === 1 ? 'channel' : 'channels'}`;

/** Why the code of a channel, or of an engine, does not count as read. */
export const CODE_STATE_REASONS = [
  /** No gateway serves the engine. */
  'no_gateway',
  /** The gateway is older than the release that reads code: update it. */
  'gateway_too_old',
  /**
   * The reader is off: for every engine while it is not released (CODE_READER_RELEASED), and
   * after that where the operator stops it (CODE_USES_OFF).
   */
  'switched_off',
  /** The gateway has not come to it yet. */
  'not_read_yet',
  /** The channel was saved after the last read; what is stored is of an older version. */
  'newer_version',
  ...CODE_CHANNEL_FAILURES,
  /** The hub's own check refused what the gateway sent. */
  'refused',
  /** Scripts that run could not be read, or not to their end. */
  'scripts_not_read',
  /** Something was found and left out: a value that may not leave, or one over a limit. */
  'left_out',
] as const;
export type CodeStateReason = (typeof CODE_STATE_REASONS)[number];
export const CODE_STATES = ['read', 'partly_read', 'not_read'] as const;

export const CODE_LIMITS = {
  maxScripts: 5_000,
  maxUses: 500,
  maxTables: 50,
  maxStepDepth: 8,
  /** One item, and one frame. A link frame may be 4 MiB. */
  maxItemBytes: 512 * 1024,
  maxFrameBytes: 1024 * 1024,
  maxItems: 100,
} as const;

const count = z.number().int().min(0).max(1_000_000);
const text = (pattern: RegExp, max: number) => z.string().max(max).regex(pattern);
const uuid = text(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 36);
const name = text(/^[A-Za-z0-9_][A-Za-z0-9_$#.-]{0,127}$/, 128);

const place = {
  kind: z.enum(CODE_SCRIPT_KINDS),
  /** The connector's metaDataId; none for a channel script. */
  connector: count.optional(),
  /** The number of the step or rule; inside an iterator, the numbers from the outside in. */
  step: z.array(count).min(1).max(CODE_LIMITS.maxStepDepth).optional(),
};

export const codeScriptSchema = z
  .strictObject({
    place: z.strictObject(place),
    on: z.boolean(),
    state: z.enum(CODE_SCRIPT_STATES),
    reason: z.enum(CODE_NOT_READ_REASONS).optional(),
  })
  .refine((one) => (one.state === 'not_read') === (one.reason !== undefined));
export type CodeScriptItem = z.infer<typeof codeScriptSchema>;

export const codeAddressSchema = z.strictObject({
  scheme: z.enum(['http', 'https', 'ftp', 'ftps', 'sftp', 'smb']).optional(),
  host: text(/^[A-Za-z0-9_.:-]+$/, 253).optional(),
  port: z.number().int().min(1).max(65_535).optional(),
  instance: name.optional(),
  database: name.optional(),
  path: text(/^(?:\/[A-Za-z0-9_.-]{1,40}){1,16}$/, 656).optional(),
  folder: text(
    /^(?:[A-Za-z]:)?\/?(?:[A-Za-z0-9_$#. -]{1,64}(?:\/[A-Za-z0-9_$#. -]{1,64}){0,15})?$/,
    1_024,
  )
    .min(1)
    .optional(),
  /** The path or the folder goes on, with a part that is not known or not shown. */
  cut: z.literal(true).optional(),
  channel: text(/^[A-Za-z0-9_][A-Za-z0-9 _-]{0,63}$/, 64).optional(),
  channel_id: uuid.optional(),
});
export type CodeAddress = z.infer<typeof codeAddressSchema>;

export const codeUseSchema = z
  .strictObject({
    place: z.strictObject({
      ...place,
      /** The code template the call stands in; `line` is then a line of the template. */
      template: text(/^[A-Za-z0-9_][A-Za-z0-9 _.()-]{0,127}$/, 128).optional(),
    }),
    line: count.optional(),
    on: z.boolean(),
    kind: z.enum(CODE_USE_KINDS),
    operation: z.enum(CODE_OPERATIONS),
    address: codeAddressSchema,
    tables: z
      .array(
        text(/^[A-Za-z_][A-Za-z0-9_$ -]{0,127}(?:\.[A-Za-z_][A-Za-z0-9_$ -]{0,127}){0,3}$/, 512),
      )
      .max(CODE_LIMITS.maxTables),
    tables_not_known: count,
    sure: z.enum(CODE_SURE),
    one_of: z.boolean(),
    reason: z.enum(CODE_NOT_KNOWN_REASONS).optional(),
    variable: text(/^[A-Za-z_$][A-Za-z0-9_$.-]{0,63}$/, 64).optional(),
  })
  .refine(
    (one) =>
      (one.sure === 'not_known') === (one.reason !== undefined) &&
      (one.variable === undefined || one.sure === 'not_known'),
  );
export type CodeUseItem = z.infer<typeof codeUseSchema>;

/** What was found and is not in the item. */
export const codeDroppedSchema = z.strictObject({
  values: count,
  uses: count,
  tables: count,
  alternatives: count,
  scripts: count,
});
export type CodeDropped = z.infer<typeof codeDroppedSchema>;

/** One channel version, or that its code could not be read. */
export const codeItemSchema = z.discriminatedUnion('state', [
  z.strictObject({
    state: z.literal('read'),
    channel_id: uuid,
    revision: z.number().int().min(0).max(2_147_483_647),
    /** Raised when the reader's answer to the same code changes. */
    reader_version: z.number().int().min(1).max(1_000_000),
    scripts: z.array(codeScriptSchema).max(CODE_LIMITS.maxScripts),
    uses: z.array(codeUseSchema).max(CODE_LIMITS.maxUses),
    dropped: codeDroppedSchema,
  }),
  z.strictObject({
    state: z.literal('not_read'),
    channel_id: uuid,
    reader_version: z.number().int().min(1).max(1_000_000),
    reason: z.enum(CODE_CHANNEL_FAILURES),
  }),
]);
export type CodeItem = z.infer<typeof codeItemSchema>;
export type CodeReadItem = Extract<CodeItem, { state: 'read' }>;

/**
 * Gateway -> hub. The items are checked one by one (`codeItemSchema`) and not with the frame: one
 * item the hub refuses must not cost the others, nor the link.
 */
export const codeUsesPayloadSchema = z.strictObject({
  engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
  items: z.array(z.unknown()).min(1).max(CODE_LIMITS.maxItems),
});
export type CodeUsesPayload = z.infer<typeof codeUsesPayloadSchema>;

/** The hub's `error` code when it did not store every item of a frame (with the engine id). */
export const CODE_USES_REFUSED = 'code_uses_refused';

/** The reader's answer, as `readChannelCode` of `@fivo/engine-connector/code` gives it. */
export interface ReadCode {
  scripts: readonly {
    place: { kind: string; connector?: number; step?: number[] };
    on: boolean;
    state: string;
    reason?: string;
  }[];
  uses: readonly ReadCodeUse[];
  dropped: Omit<CodeDropped, 'scripts'>;
}
interface ReadCodeUse {
  place: { kind: string; connector?: number; step?: number[]; template?: string };
  line?: number;
  on: boolean;
  kind: string;
  operation: string;
  address: {
    [K in keyof Omit<CodeAddress, 'channel_id' | 'scheme'>]?: Exclude<CodeAddress[K], undefined>;
  } & { scheme?: string; channelId?: string };
  tables: string[];
  tablesNotKnown: number;
  sure: string;
  oneOf: boolean;
  reason?: string;
  variable?: string;
}

const bytes = (value: unknown): number => new TextEncoder().encode(JSON.stringify(value)).length;

/** Drops from the end until the list fits into `room` bytes; how many went. */
function fitBytes(list: unknown[], room: number): number {
  let size = 2;
  const keep = list.findIndex((one) => (size += bytes(one) + 1) > room);
  return keep === -1 ? 0 : list.splice(keep).length;
}

/**
 * The item of one channel version. Each script and each use goes through its schema: one that
 * does not fit is dropped and counted, as is what goes over a limit. Nothing is cut.
 */
export function codeItem(
  channel: { channel_id: string; revision: number; reader_version: number },
  read: ReadCode,
): CodeReadItem {
  const dropped: CodeDropped = { ...read.dropped, scripts: 0 };
  const scripts: CodeScriptItem[] = [];
  for (const script of read.scripts) {
    const parsed = codeScriptSchema.safeParse(script);
    if (parsed.success && scripts.length < CODE_LIMITS.maxScripts) scripts.push(parsed.data);
    else dropped.scripts += 1;
  }
  const uses: CodeUseItem[] = [];
  for (const { address, tablesNotKnown, oneOf, ...use } of read.uses) {
    const { channelId, ...parts } = address;
    const parsed = codeUseSchema.safeParse({
      ...use,
      address: channelId === undefined ? parts : { ...parts, channel_id: channelId },
      tables_not_known: tablesNotKnown,
      one_of: oneOf,
    });
    if (parsed.success && uses.length < CODE_LIMITS.maxUses) uses.push(parsed.data);
    else dropped.uses += 1;
  }
  const room = CODE_LIMITS.maxItemBytes - 1_024;
  dropped.scripts += fitBytes(scripts, room);
  dropped.uses += fitBytes(uses, room - bytes(scripts));
  return { state: 'read', ...channel, scripts, uses, dropped };
}

/** The reader's form of a use, for the reader's own check on the hub. */
export function readCodeUse(use: CodeUseItem): ReadCodeUse {
  const { address, tables_not_known: tablesNotKnown, one_of: oneOf, ...rest } = use;
  const { channel_id: channelId, ...parts } = address;
  return {
    ...rest,
    address: channelId === undefined ? parts : { ...parts, channelId },
    tablesNotKnown,
    oneOf,
  } as ReadCodeUse;
}

/** The items as frames, each well below what the link takes. */
export function splitCodeItems(engineId: string, items: readonly CodeItem[]): CodeUsesPayload[] {
  const frames: CodeUsesPayload[] = [];
  let size = Infinity;
  for (const item of items) {
    const more = bytes(item) + 1;
    const last = frames.at(-1);
    if (
      last === undefined ||
      size + more > CODE_LIMITS.maxFrameBytes ||
      last.items.length >= CODE_LIMITS.maxItems
    ) {
      frames.push({ engine_id: engineId, items: [item] });
      size = 256 + more;
    } else {
      last.items.push(item);
      size += more;
    }
  }
  return frames;
}
