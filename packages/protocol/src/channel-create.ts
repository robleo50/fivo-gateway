/**
 * M20 U5c: a person creates a channel on an engine: new, a clone of a channel of the same
 * engine, or an import of a file (docs/design/m20-engine-administrator.md, U5; D-172, D-176).
 *
 * The command is the existing `channel.import`, issued by a person: a second use of it beside
 * an agent's. What differs is the frame:
 *
 *   { channel_id, name, definition, stopped: true, restore_from? }
 *
 * `channel_id` is always a new id the hub made. `definition` is the prepared text
 * (`prepareChannel` below): the new id and name, disabled, initial state STOPPED, and no
 * export data of another engine. For a clone, `restore_from` names the source channel on the
 * same engine and the revision that was read: the gateway puts every masked value back from
 * it. Without it no mask word is taken. Nothing here deploys, starts or overwrites a channel.
 *
 * A gateway takes this frame only from a person (no `issued_by`), and an agent's import frame
 * only from an agent. Neither is ever read as the other: the two schemas are strict.
 */
import { z } from 'zod';
import type { ChannelDiff } from './channel-save';
import { BACKUP_LIMITS } from './engine-backups';
import { DEFINITION_MASK } from './engine-reads';

/** The gateway feature a person's create needs (GATEWAY_FEATURE_MINIMUMS). */
export const CHANNEL_CREATE_FEATURE = 'channel_create';

export const CHANNEL_CREATE_KINDS = ['new', 'clone', 'import'] as const;
export type ChannelCreateKind = (typeof CHANNEL_CREATE_KINDS)[number];

/** The state every created channel has: it is disabled, and would come up stopped. */
export const CREATED_INITIAL_STATE = 'STOPPED';

/** OIE's (and Mirth's) own limit of a channel's name. */
export const CHANNEL_NAME_MAX = 40;

const nothing = 'nothing was created.';

/**
 * Every refusal and failure by its fixed code. `mayExist` is absent when it is certain that
 * the engine has no new channel; true when the engine may have (or has) it.
 */
export const CHANNEL_CREATE_REASONS = {
  name_missing: { text: `Give the channel a name; ${nothing}` },
  name_too_long: {
    text: `A channel name has at most ${CHANNEL_NAME_MAX} characters; ${nothing}`,
  },
  name_characters: {
    text: `A channel name has only letters, digits, spaces, hyphens and underscores; ${nothing}`,
  },
  name_exists: {
    text: `This engine already has a channel with that name; ${nothing} Fivo never overwrites a channel: choose another name.`,
  },
  channel_exists: {
    text: `The engine already has a channel with the new id; ${nothing} Review it again to get another id.`,
  },
  mask_in_import: {
    text: `The definition still holds masked secrets (dots). Type each of those passwords or keys again; ${nothing}`,
  },
  mask_without_source: {
    text: `A masked value has no field on the source channel to be filled from (a renamed or retyped connector, or a changed text around it). Type that value again; ${nothing}`,
  },
  secret_destination_changed: {
    text: `A connector’s address or security settings differ from the source channel’s while it still holds a masked secret. Type the secrets of that connector again; ${nothing}`,
  },
  sample_messages: {
    text: 'The definition holds sample messages. Fivo does not take message content; remove them. Nothing was created.',
  },
  source_moved: {
    text: `The source channel changed on the engine after it was read; ${nothing} Start the clone again.`,
  },
  number_not_kept: {
    text: `The channel holds a number Fivo cannot write exactly as it is (1.0, for example); ${nothing} Use the engine’s own administrator for it.`,
  },
  forbidden_character: {
    text: `The channel holds a control character the engine cannot store; ${nothing}`,
  },
  bad_definition: { text: `This is not a definition of one channel; ${nothing}` },
  definition_too_large: { text: `The channel is too large; ${nothing}` },
  not_found: { text: `The engine no longer has the source channel; ${nothing}` },
  answer_too_large: { text: `The source channel is too large to read; ${nothing}` },
  bad_answer: { text: `The source channel could not be read; ${nothing}` },
  read_unavailable: { text: `The source channel could not be read from the engine; ${nothing}` },
  gateway_refused: { text: `The gateway refused to read the source channel; ${nothing}` },
  confirmation_required: { text: `Review what will be created again; ${nothing}` },
  reason_required: { text: `Give a reason of 1 to 200 characters; ${nothing}` },
  approval_ref_required: {
    text: `A new channel on a customer engine needs the reference of the customer’s written approval; ${nothing}`,
  },
  approval_ref_looks_secret: {
    text: 'The approval reference looks like a secret; give the reference only. Nothing was created.',
  },
  backup_key_missing: {
    text: `Fivo cannot seal the definition on this server (BACKUP_SECRETS_KEY); ${nothing}`,
  },
  gateway_too_old: {
    text: `This engine’s gateway must be updated before a channel can be created; ${nothing}`,
  },
  tool_not_allowed: {
    text: `This engine’s gateway must be updated before a channel can be created; ${nothing}`,
  },
  controls_disabled: { text: `Channel controls are off for this engine; ${nothing}` },
  gateway_unavailable: { text: `The gateway of this engine is not connected; ${nothing}` },
  engine_not_ready: {
    text: `The gateway has no session with the engine yet; ${nothing} Try again in a moment.`,
  },
  engine_error: { text: `The engine could not be asked; ${nothing}` },
  import_not_taken: { text: `The engine did not take the channel; ${nothing}` },
  import_not_sent: { text: `The channel could not be sent to the gateway; ${nothing}` },
  edits_unreadable: { text: `The channel could not be sent to the gateway; ${nothing}` },
  bad_args: { text: `The gateway did not accept the channel; ${nothing}` },
  deadline_passed: { text: `The gateway got the command too late and did not run it; ${nothing}` },
  renewal_running: {
    text: `A certificate renewal is running on this engine; ${nothing} Try again when it has ended.`,
  },
  stored_differs: {
    text: 'The engine took the channel but holds something other than what was sent. It is not deployed. Check it on the engine, and remove it there if it is wrong.',
    mayExist: true,
  },
  create_unverified: {
    text: 'It is not known whether the engine created the channel: its answer was lost or could not be checked. Look for it in the channel list before you try again.',
    mayExist: true,
  },
} as const satisfies Record<string, { text: string; mayExist?: true }>;
export type ChannelCreateReason = keyof typeof CHANNEL_CREATE_REASONS;

const UNKNOWN_END = {
  text: 'It is not known whether the channel was created. Look for it in the channel list and the Audit log before you try again.',
  mayExist: true,
};

/** The sentence of a code. A code nobody listed is never answered as "nothing was created". */
export function channelCreateReason(code: string): { text: string; mayExist: boolean } {
  const known = Object.hasOwn(CHANNEL_CREATE_REASONS, code)
    ? (CHANNEL_CREATE_REASONS[code as ChannelCreateReason] as { text: string; mayExist?: true })
    : UNKNOWN_END;
  return { text: known.text, mayExist: known.mayExist === true };
}

/** What is wrong with a channel's name (OIE's own rule), or null. */
export function channelNameProblem(
  name: string,
): 'name_missing' | 'name_too_long' | 'name_characters' | null {
  if (name.trim() === '') return 'name_missing';
  if (name.length > CHANNEL_NAME_MAX) return 'name_too_long';
  return /^[a-zA-Z_0-9\- ]*$/.test(name) ? null : 'name_characters';
}

// ---------------------------------------------------------------------------------------
// The definition that is created. Pure: the browser, the api and the tests run the same.
// ---------------------------------------------------------------------------------------

type Obj = Record<string, unknown>;
const isObj = (value: unknown): value is Obj =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const SAMPLE_KEYS: ReadonlySet<string> = new Set(['inboundtemplate', 'outboundtemplate']);
const isSampleKey = (key: string): boolean => SAMPLE_KEYS.has(key.toLowerCase());

/** The channel object of a definition text (`{"channel": {...}}`, or the channel bare). */
export function channelObjectOf(definition: string): Obj | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(definition);
  } catch {
    return null;
  }
  if (!isObj(parsed)) return null;
  const channel = isObj(parsed.channel) ? parsed.channel : parsed;
  return isObj(channel.sourceConnector) && isObj(channel.properties) ? channel : null;
}

/** The channel's connectors, the source first, whatever form the list has. */
export function connectorsOfChannel(channel: Obj): Obj[] {
  const list = isObj(channel.destinationConnectors)
    ? channel.destinationConnectors.connector
    : undefined;
  return [channel.sourceConnector, ...(Array.isArray(list) ? list : [list])].filter(isObj);
}

/**
 * The definition that is created: `definition` with the new id and name, revision 0, disabled
 * and with the initial state STOPPED. Its export data is replaced: an exported file carries
 * another engine's code template libraries, dependencies, tags, user and dates, and none of
 * them is created here. Null when the text is not one channel.
 */
export function prepareChannel(
  definition: string,
  created: { channelId: string; name: string },
): string | null {
  const channel = channelObjectOf(definition);
  if (channel === null) return null;
  const exported = isObj(channel.exportData) ? channel.exportData : {};
  const metadata = isObj(exported.metadata) ? exported.metadata : {};
  return JSON.stringify({
    channel: {
      ...channel,
      id: created.channelId,
      name: created.name,
      revision: 0,
      properties: { ...(channel.properties as Obj), initialState: CREATED_INITIAL_STATE },
      exportData: {
        metadata: {
          enabled: false,
          ...(isObj(metadata.pruningSettings) ? { pruningSettings: metadata.pruningSettings } : {}),
        },
      },
    },
  });
}

/** True when the text is prepared: this id and name, disabled, stopped. */
export function isPreparedChannel(
  definition: string,
  created: { channelId: string; name: string },
): boolean {
  const channel = channelObjectOf(definition);
  if (channel === null) return false;
  const exported = isObj(channel.exportData) ? channel.exportData : {};
  const metadata = isObj(exported.metadata) ? exported.metadata : {};
  return (
    channel.id === created.channelId &&
    channel.name === created.name &&
    (channel.properties as Obj).initialState === CREATED_INITIAL_STATE &&
    metadata.enabled === false
  );
}

/**
 * What a sample message's field holds: its text, bare or as the engine writes it with an
 * attribute (`{"@encoding":"base64","$":"..."}`); '' for an empty one. Any other form is not
 * understood, so it is taken as content.
 */
function sampleOf(value: unknown): unknown {
  if (value === null || value === undefined) return '';
  if (!isObj(value)) return value;
  const { $: inner = '', ...rest } = value;
  return Object.keys(rest).every((key) => key.startsWith('@')) ? (inner ?? '') : value;
}

/** True when a sample message is anywhere in the text: anything but nothing or the mask word. */
export function holdsSampleMessage(value: unknown, key = ''): boolean {
  if (Array.isArray(value)) return value.some((item) => holdsSampleMessage(item, key));
  if (isSampleKey(key)) {
    const inside = sampleOf(value);
    return inside !== '' && inside !== DEFINITION_MASK;
  }
  return (
    isObj(value) && Object.entries(value).some(([name, item]) => holdsSampleMessage(item, name))
  );
}

/** The value without its sample messages (they are message content), and how many there were. */
export function withoutSampleMessages(value: unknown): { value: unknown; removed: number } {
  let removed = 0;
  const walk = (item: unknown): unknown => {
    if (Array.isArray(item)) return item.map(walk);
    if (!isObj(item)) return item;
    const out: Obj = {};
    for (const [key, inner] of Object.entries(item)) {
      if (!isSampleKey(key)) out[key] = walk(inner);
      else if (sampleOf(inner) !== '') removed += 1;
    }
    return out;
  };
  return { value: walk(value), removed };
}

export interface MaskedPlace {
  /** 0 is the source connector; null: one of the channel's own fields. */
  metaDataId: number | null;
  /** The connector's name; null for the channel's own fields. */
  connector: string | null;
  /** The keys of the place, from the connector (or the channel) down. */
  keys: string[];
}

/** Every place that still holds the mask word. Places, never a value. */
export function maskedPlaces(definition: string): MaskedPlace[] {
  const channel = channelObjectOf(definition);
  if (channel === null) return [];
  const connectors = connectorsOfChannel(channel);
  const found: MaskedPlace[] = [];
  const walk = (value: unknown, keys: string[], of: Obj | null): void => {
    if (typeof value === 'string') {
      if (!value.includes(DEFINITION_MASK)) return;
      found.push({
        metaDataId: of === null ? null : Number(of.metaDataId ?? 0),
        connector: of === null ? null : typeof of.name === 'string' ? of.name : '',
        keys,
      });
    } else if (Array.isArray(value)) {
      for (const item of value) walk(item, keys, of);
    } else if (isObj(value)) {
      for (const [key, item] of Object.entries(value)) walk(item, [...keys, key], of);
    }
  };
  const own = { ...channel };
  delete own.sourceConnector;
  delete own.destinationConnectors;
  walk(own, [], null);
  for (const connector of connectors) walk(connector, [], connector);
  return found;
}

export interface CreatedConnector {
  /** 0 is the source connector. */
  metaDataId: number;
  name: string;
  type: string;
  enabled: boolean;
  /** The port a listener would take once the channel runs; null when it listens on none. */
  listensOn: string | null;
}

export interface CreatedScript {
  /** "Deploy script", or the connector and the step or rule it belongs to. */
  label: string;
  lines: number;
}

const CHANNEL_SCRIPTS: readonly [string, string][] = [
  ['preprocessingScript', 'Preprocessor script'],
  ['postprocessingScript', 'Postprocessor script'],
  ['deployScript', 'Deploy script'],
  ['undeployScript', 'Undeploy script'],
];
const text = (value: unknown): string => (typeof value === 'string' ? value : '');
const port = (connector: Obj): string | null => {
  const properties = isObj(connector.properties) ? connector.properties : {};
  const listener = properties.listenerConnectorProperties;
  if (!isObj(listener)) return null;
  const value = listener.port;
  return typeof value === 'string' || typeof value === 'number' ? String(value) : null;
};

/** What a definition holds, as the confirmation shows it. No address, no secret, no code. */
export function describeChannel(definition: string): {
  connectors: CreatedConnector[];
  scripts: (CreatedScript & { code: string })[];
} {
  const channel = channelObjectOf(definition);
  if (channel === null) return { connectors: [], scripts: [] };
  const connectors = connectorsOfChannel(channel);
  const scripts: (CreatedScript & { code: string })[] = [];
  const add = (label: string, code: string): void => {
    if (code.trim() !== '') scripts.push({ label, lines: code.split('\n').length, code });
  };
  for (const [key, label] of CHANNEL_SCRIPTS) add(label, text(channel[key]));
  for (const connector of connectors) {
    const of =
      Number(connector.metaDataId ?? 0) === 0 ? 'Source' : text(connector.name) || 'Connector';
    const walk = (value: unknown, key: string, named: string): void => {
      if (typeof value === 'string') {
        if (/script$/i.test(key)) add(named === '' ? `${of}: script` : `${of}: ${named}`, value);
      } else if (Array.isArray(value)) {
        for (const item of value) walk(item, key, named);
      } else if (isObj(value)) {
        const inner = 'sequenceNumber' in value ? text(value.name) || 'unnamed step' : named;
        for (const [name, item] of Object.entries(value)) walk(item, name, inner);
      }
    };
    walk(connector, '', '');
  }
  return {
    connectors: connectors.map((connector) => ({
      metaDataId: Number(connector.metaDataId ?? 0),
      name: text(connector.name),
      type: text(connector.transportName),
      enabled: String(connector.enabled ?? true) !== 'false',
      listensOn: port(connector),
    })),
    scripts,
  };
}

// ---------------------------------------------------------------------------------------
// The signed frame and the sealed payload
// ---------------------------------------------------------------------------------------

const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());
const definitionText = z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes);
const revision = z.number().int().min(0).max(2_147_483_647);
const nameText = z.string().min(1).max(CHANNEL_NAME_MAX);

/** The arguments of the signed frame of a person's create. Strict: else `bad_args`. */
export const channelCreateArgsSchema = z.strictObject({
  channel_id: uuid,
  name: nameText,
  definition: definitionText,
  /** Always true: the gateway refuses a definition that is not disabled and stopped. */
  stopped: z.literal(true),
  /** A clone: the channel on this engine the masked values are filled from. */
  restore_from: z.strictObject({ channel_id: uuid, expected_revision: revision }).optional(),
});
export type ChannelCreateArgs = z.infer<typeof channelCreateArgsSchema>;

/** What is sealed into `commands.arguments.definition` for a person's create. */
export const channelCreatePayloadSchema = z.strictObject({
  create: z.strictObject({
    definition: definitionText,
    name: nameText,
    source: z.strictObject({ channelId: uuid, expectedRevision: revision }).nullable(),
  }),
});

/** What the gateway's result carries on success: never a definition. */
export const channelCreateResultSchema = z.object({
  /** What the engine says after the create; null when its answer does not tell. */
  enabled: z.boolean().nullable(),
  /** How many masked values were filled from the source channel. */
  filled: z.number().int().min(0),
});

// ---------------------------------------------------------------------------------------
// The people's routes (apps/api channel-create-routes.ts)
// ---------------------------------------------------------------------------------------

const createFields = {
  kind: z.enum(CHANNEL_CREATE_KINDS),
  name: z.string().max(400),
  /** The definition as the person has it. Its own id is never used. */
  definition: definitionText,
  /** A clone, and only a clone: the channel it is made from and the revision that was read. */
  source: z.strictObject({ channelRowId: uuid, expectedRevision: revision }).optional(),
};
const sourceOfClone = (value: { kind: ChannelCreateKind; source?: unknown }): boolean =>
  (value.kind === 'clone') === (value.source !== undefined);

/** POST /orgs/:orgId/engines/:engineId/channel-create/review */
export const ChannelCreateReviewRequestSchema = z
  .strictObject(createFields)
  .refine(sourceOfClone, { message: 'source goes with a clone, and only with a clone' });
export type ChannelCreateReviewRequest = z.infer<typeof ChannelCreateReviewRequestSchema>;

export interface ChannelCreateReviewResponse {
  /** The id the channel gets: made by Fivo, never the file's or the source's. */
  channelId: string;
  name: string;
  connectors: CreatedConnector[];
  scripts: CreatedScript[];
  /** A clone: what differs from the source channel. Places, never a value. */
  diff?: ChannelDiff;
  /** A clone that listens on the same port as its source: only one of the two can run. */
  samePort: string | null;
  /** Send this back with the create: it confirms exactly this channel on this engine. */
  confirmDigest: string;
}

/** POST /orgs/:orgId/engines/:engineId/channel-create */
export const ChannelCreateRequestSchema = z
  .strictObject({
    ...createFields,
    channelId: uuid,
    confirmDigest: z.string().regex(/^[0-9a-f]{64}$/),
    reason: z.string().trim().min(1).max(BACKUP_LIMITS.maxReasonChars),
    /** The customer's written approval (D-51): required on an engine not classified test. */
    approvalRef: z.string().trim().min(1).max(160).optional(),
  })
  .refine(sourceOfClone, { message: 'source goes with a clone, and only with a clone' });
export type ChannelCreateRequest = z.infer<typeof ChannelCreateRequestSchema>;

export interface ChannelCreateResponse {
  commandId: string;
  channelId: string;
  name: string;
  status: 'succeeded' | 'failed' | 'pending';
  /** A fixed code when failed (CHANNEL_CREATE_REASONS); null otherwise. */
  reason: string | null;
  summary: string;
  /** What the engine says after the create; null when not known. */
  enabled: boolean | null;
  /** With `secret_destination_changed`: the connectors whose secrets must be typed again. */
  retypeConnectors?: number[];
}

/** POST /orgs/:orgId/engines/:engineId/channels/:channelRowId/export */
export interface ChannelExportResponse {
  name: string;
  revision: number;
  /** The definition as the read gives it: every secret and sample message masked. */
  definition: string;
}

/** The first line of an exported file. */
export const CHANNEL_EXPORT_NOTE = `Exported from Fivo. Passwords, keys and sample messages are masked as ${DEFINITION_MASK}: type them again before this channel is used.`;
