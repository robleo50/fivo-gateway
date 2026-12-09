/**
 * The gateway link: one envelope, eleven message types, the same on the WebSocket and on the
 * long-poll fallback. Times are epoch milliseconds. See docs/design/m4-engine-gateway.md.
 */
import { z } from 'zod';

export const PROTOCOL_VERSION = 1;

export const MESSAGE_TYPES = [
  'hello',
  'proof',
  'config',
  'snapshot',
  'delta',
  'command',
  'progress',
  'result',
  'cancel',
  'heartbeat',
  'error',
] as const;
export type MessageType = (typeof MESSAGE_TYPES)[number];

const id = z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/);
const time = z.number().int().nonnegative();
const base64Url = z.string().regex(/^[A-Za-z0-9_-]+$/);
/** A Mirth channel id. */
export const channelIdSchema = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

/** A body with its Ed25519 signature over the canonical JSON of `body` (see signing.ts). */
export const signedSchema = z.strictObject({ body: z.unknown(), sig: base64Url });
export type Signed = z.infer<typeof signedSchema>;

/** Engine credentials sealed to the gateway's X25519 key (see sealing.ts). */
export const sealedSchema = z.strictObject({ enc: base64Url, ct: base64Url });
export type Sealed = z.infer<typeof sealedSchema>;

export const engineConfigSchema = z.strictObject({
  engine_id: id,
  kind: z.literal('mirth').default('mirth'),
  /** `https://host[:port]`, nothing else. */
  base_url: z.string().regex(/^https:\/\/[^/?#@\s]+$/),
  /** SHA-256 of the engine's certificate, colon-separated hex. */
  fingerprint: z.string().regex(/^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/),
  /** The server id the engine must answer with. */
  server_id: z.string().min(1).max(128),
  poll_interval_s: z.number().int().min(10).max(3600).default(60),
  /** Channel controls are off unless Fivo turns them on for this engine. */
  controls_enabled: z.boolean().default(false),
  credentials: sealedSchema.nullable().default(null),
});
export type EngineConfig = z.infer<typeof engineConfigSchema>;

/** The body of a signed `config`. `seq` only grows; a gateway refuses a lower one. */
export const configBodySchema = z.strictObject({
  org_id: id,
  gateway_id: id,
  seq: z.number().int().nonnegative(),
  issued_at: time,
  heartbeat_interval_s: z.number().int().min(5).max(60).default(15),
  engines: z.array(engineConfigSchema).max(64),
});
export type ConfigBody = z.infer<typeof configBodySchema>;

export const READ_TOOLS = ['engine.read_status'] as const;
export const CONTROL_TOOLS = [
  'channel.start',
  'channel.stop',
  'channel.pause',
  'channel.resume',
  'channel.deploy',
  'channel.redeploy',
  'channel.undeploy',
] as const;
export const TOOLS = [...READ_TOOLS, ...CONTROL_TOOLS] as const;
export type Tool = (typeof TOOLS)[number];
export type ControlTool = (typeof CONTROL_TOOLS)[number];

/** The body of a signed `command`. `tool` is free text here: the gateway's allowlist decides. */
export const commandBodySchema = z.strictObject({
  id,
  org_id: id,
  gateway_id: id,
  engine_id: id,
  tool: z.string().min(1).max(64),
  args: z.record(z.string(), z.unknown()).default({}),
  issued_at: time,
  deadline: time,
});
export type CommandBody = z.infer<typeof commandBodySchema>;

export const REFUSAL_REASONS = [
  'malformed',
  'bad_signature',
  'wrong_org',
  'wrong_gateway',
  'unknown_engine',
  'deadline_passed',
  'replayed',
  'tool_not_allowed',
  'controls_disabled',
  'bad_args',
] as const;
export type RefusalReason = (typeof REFUSAL_REASONS)[number];

const connectorStateSchema = z.strictObject({
  meta_data_id: z.number().int(),
  name: z.string(),
  state: z.string(),
  queued: z.number().int(),
});

/** One channel as the poller saw it. Names go to Fivo; they never go into gateway logs. */
export const channelStateSchema = z.strictObject({
  channel_id: z.string().min(1).max(128),
  name: z.string(),
  state: z.string(),
  queued: z.number().int(),
  received: z.number().int().nullable(),
  sent: z.number().int().nullable(),
  error: z.number().int().nullable(),
  filtered: z.number().int().nullable(),
  connectors: z.array(connectorStateSchema),
});
export type ChannelState = z.infer<typeof channelStateSchema>;

export const engineHealthSchema = z.strictObject({
  reachable: z.boolean(),
  /** A fixed code, never engine text: `ok`, `login_refused`, `pin_mismatch`, ... */
  code: z.string().max(64),
  version: z.string().max(64).nullable(),
  checked_at: time,
});
export type EngineHealth = z.infer<typeof engineHealthSchema>;

export const payloadSchemas = {
  /** Hub -> gateway, first frame: the nonce to sign and the hub's clock. */
  hello: z.strictObject({ nonce: base64Url.min(16), server_time: time }),
  /** Gateway -> hub: the nonce signed with the client certificate's private key. */
  proof: z.strictObject({
    nonce: base64Url,
    signature: base64Url,
    gateway_id: id,
    version: z.string().max(64),
  }),
  config: signedSchema,
  /** Every channel of one engine. `channels` is null while the engine has never answered. */
  snapshot: z.strictObject({
    engine_id: id,
    seq: z.number().int().nonnegative(),
    taken_at: time,
    engine: engineHealthSchema,
    channels: z.array(channelStateSchema).nullable(),
  }),
  /** Only what changed since the last snapshot or delta of that engine. */
  delta: z.strictObject({
    engine_id: id,
    seq: z.number().int().nonnegative(),
    taken_at: time,
    engine: engineHealthSchema.optional(),
    changed: z.array(channelStateSchema),
    removed: z.array(z.string()),
  }),
  command: signedSchema,
  progress: z.strictObject({
    command_id: id,
    engine_id: id,
    /** The channel state on this read; `UNDEPLOYED` when the status call answers 404. */
    state: z.string().max(64),
    attempt: z.number().int().positive(),
    at: time,
  }),
  result: z.strictObject({
    command_id: z.string().max(128),
    status: z.enum(['ok', 'refused', 'failed', 'timeout', 'cancelled']),
    /** A refusal reason, or a fixed failure code. */
    reason: z.string().max(64).optional(),
    final_state: z.string().max(64).optional(),
    data: z.record(z.string(), z.unknown()).optional(),
    at: time,
  }),
  cancel: z.strictObject({ command_id: id }),
  /** Both ways. The hub's carries its clock. */
  heartbeat: z.strictObject({ server_time: time.optional() }),
  /** `sequence_gap` from the hub asks for a full snapshot (of `engine_id`, or of every engine). */
  error: z.strictObject({
    code: z.string().max(64),
    message: z.string().max(500),
    engine_id: id.optional(),
  }),
} as const satisfies Record<MessageType, z.ZodType>;

export type Payload<T extends MessageType> = z.infer<(typeof payloadSchemas)[T]>;
export interface Envelope<T extends MessageType = MessageType> {
  v: typeof PROTOCOL_VERSION;
  type: T;
  id: string;
  ts: number;
  payload: Payload<T>;
}
export type AnyEnvelope = { [T in MessageType]: Envelope<T> }[MessageType];

const envelopeShape = z.looseObject({
  v: z.number().int(),
  type: z.string(),
  id,
  ts: time,
  payload: z.unknown(),
});

export class ProtocolError extends Error {
  constructor(
    readonly code: 'unsupported_version' | 'unknown_type' | 'malformed',
    message: string,
  ) {
    super(message);
    this.name = 'ProtocolError';
  }
}

/** Parses one envelope. An unknown major version is refused with a clear error. */
export function parseEnvelope(input: unknown): AnyEnvelope {
  const shape = envelopeShape.safeParse(input);
  if (!shape.success) throw new ProtocolError('malformed', 'not a gateway envelope');
  const { v, type, payload } = shape.data;
  if (v !== PROTOCOL_VERSION) {
    throw new ProtocolError(
      'unsupported_version',
      `protocol version ${v} is not supported; this side speaks version ${PROTOCOL_VERSION}`,
    );
  }
  if (!(MESSAGE_TYPES as readonly string[]).includes(type)) {
    throw new ProtocolError('unknown_type', 'unknown message type');
  }
  const parsed = payloadSchemas[type as MessageType].safeParse(payload);
  if (!parsed.success) throw new ProtocolError('malformed', `malformed ${type} payload`);
  return { v, type, id: shape.data.id, ts: shape.data.ts, payload: parsed.data } as AnyEnvelope;
}

let counter = 0;
/** Builds an envelope with an id that is unique across processes and restarts. */
export function makeEnvelope<T extends MessageType>(
  type: T,
  payload: Payload<T>,
  now: number = Date.now(),
): Envelope<T> {
  counter = (counter + 1) % 0xffffff;
  const random = Math.floor(Math.random() * 0xffffffff).toString(36);
  const id = `${now.toString(36)}-${counter.toString(36)}-${random}`;
  return { v: PROTOCOL_VERSION, type, id, ts: now, payload };
}

/** Request and answer bodies of the HTTPS routes next to the WebSocket. */
export const enrollRequestSchema = z.strictObject({
  token: z.string().min(16).max(256),
  /** PKCS#10 request for the gateway's P-256 TLS key, PEM. */
  csr: z.string().max(8192),
  /** The gateway's X25519 sealing public key, raw 32 bytes, base64url. */
  sealing_public_key: base64Url.length(43),
});
export const enrollResponseSchema = z.object({
  gateway_id: id,
  org_id: id,
  certificate: z.string(),
  chain: z.string(),
  /** Fivo's Ed25519 command-signing public key, raw 32 bytes, base64url. */
  command_public_key: base64Url.length(43),
  /** Where the hub is reached, when the api knows it (4b). */
  hub_url: z.string().max(512).optional(),
});
export const renewRequestSchema = z.strictObject({ csr: z.string().max(8192) });
export const renewResponseSchema = z.object({ certificate: z.string(), chain: z.string() });
export const pollRequestSchema = z.strictObject({ session: z.string().max(128).nullable() });
export const pollResponseSchema = z.object({
  session: z.string().max(128),
  messages: z.array(z.unknown()),
});
export const sendRequestSchema = z.strictObject({
  session: z.string().max(128),
  messages: z.array(z.unknown()).max(256),
});
