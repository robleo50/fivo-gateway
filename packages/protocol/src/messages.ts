/**
 * The gateway link: one envelope, twelve message types, the same on the WebSocket and on the
 * long-poll fallback. Times are epoch milliseconds. See docs/design/m4-engine-gateway.md.
 */
import { z } from 'zod';
import { openCodeViewSchema } from './code-view';
import { AgentControlLevelSchema, CommandIssuerSchema } from './agent-control';
import { AI_CHANNEL_STATES } from './ai-channel-changes';
import { certificatesPayloadSchema } from './certificates';
import { codeUsesPayloadSchema } from './code-uses';
import { factsPayloadSchema } from './inventory';
import { tlsProbesPayloadSchema } from './tls-probes';
import { accessPayloadSchema } from './access';
import { databaseProfileSchema, engineDatabasePayloadSchema } from './engine-database';
import { SUPPORTING_DATABASE_LIMITS, supportingDatabaseSchema } from './supporting-databases';
import { deploymentsPayloadSchema } from './deployments';
import {
  pluginAckPayloadSchema,
  pluginPayloadSchema,
  pluginRulesPayloadSchema,
  pluginTurnIdSchema,
} from './engine-plugin';
import { ENGINE_FAMILY_EVIDENCE } from './supported-engine-versions';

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
  // M11 IS1: the inventory facts of one engine, gateway to hub. A gateway built before M11
  // never sends it; the hub stores nothing for such a gateway and refuses nothing.
  'facts',
  // M13 CC3: the certificate metadata of one engine, gateway to hub. A gateway below the
  // `certificates` feature minimum never sends it.
  'certificates',
  // M13 CC2: the TLS handshake facts of one engine's endpoints, gateway to hub. A gateway
  // below the `tls_probe` feature minimum never sends it.
  'tls_probes',
  // M13 CC4: the users and access events of one engine, gateway to hub. A gateway below
  // the `access` feature minimum never sends it.
  'access',
  // M17 F1: what a gateway saw of one engine's deployments, gateway to hub. Sent only for an
  // engine whose signed config says `deployment_facts`.
  'deployments',
  // M32 R1: what a gateway read of an engine's Fivo plugin (state, chained records, a chain
  // fault, a rules answer), gateway to hub; and one signed rule set for one engine, hub to
  // gateway. Only for an engine whose signed config says `engine_plugin`, and only to a
  // gateway at the `engine_plugin` feature minimum (an older one refuses an unknown type).
  'plugin',
  'plugin_rules',
  // M32 R1: the hub stored a whole turn of `plugin` frames, hub to gateway.
  'plugin_ack',
  // M30 L3: one pass over one engine's own database, gateway to hub. Sent only for an engine
  // whose signed config carries a `database` profile.
  'engine_database',
  // M35 O2: what the code of an engine's channels reads and writes, gateway to hub. Sent only
  // for an engine whose signed config says `code_uses`.
  'code_uses',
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
  /**
   * M10 AC2a: reads that are off unless listed here (`server_log`, `message_content`; test
   * engine only until a customer's written approval, D-51). Absent means none.
   */
  sensitive_reads: z
    .array(z.enum(['server_log', 'message_content']))
    .max(2)
    .optional(),
  /**
   * The engine's agent control level (M10). Absent means off: the hub leaves it out at off,
   * so a config for a gateway built before M10 is unchanged.
   */
  agent_control_level: AgentControlLevelSchema.default('off'),
  /**
   * M38 C1a: whether agents may change this engine's channels and the code they share
   * (ai-channel-changes.ts). Absent counts as locked: a gateway that knows the key refuses
   * such a command until the hub says `open`. The hub sends it only to a gateway at the
   * release that knows it (`ai_channel_changes` in gateway-labels.ts).
   */
  ai_channel_changes: z.enum(AI_CHANNEL_STATES).optional(),
  /**
   * M17 F1: the gateway reports this engine's deployments (deployments.ts). Absent means off:
   * the hub leaves it out while it is off, so a config for a gateway built before it is
   * unchanged, and sends it only to a gateway at the release that knows it.
   */
  deployment_facts: z.boolean().optional(),
  /**
   * M17 F1: Fivo keeps every saved version of this engine's channels. The gateway notices a
   * save at each status check, and runs the inventory sync's copy (`backup.channel`,
   * `issued_by: system`) at every agent control level. Absent means off, as above.
   */
  keep_versions: z.boolean().optional(),
  /**
   * M20 engine lifecycle: the access pass sends the engine's stop and start events as
   * `lifecycle` items and asks for a pass early when the engine came back, changed version
   * or redeployed everything (access.ts). Absent means off, as above: the hub sends it only
   * to a gateway at the release that knows it (`lifecycle_events` in gateway-labels.ts).
   */
  lifecycle_events: z.boolean().optional(),
  /**
   * M27 (m27-deploy-facts): each channel state carries the engine's lifetime counters
   * (`lifetime_*` of channelStateSchema), read from the status answer the poller already
   * has. Absent means off, as above: the hub sends it only to a gateway at the release that
   * knows it (`lifetime_counters` in gateway-labels.ts).
   */
  lifetime_counters: z.boolean().optional(),
  /**
   * M32 R1 (engine-plugin-watch): the gateway looks for the Fivo plugin in this engine's
   * plugin list and, when it is there, collects its record and delivers rule sets
   * (plugin.ts). Absent means off: no call is added. The hub sends it only to a gateway at
   * the release that knows it (`engine_plugin` in gateway-labels.ts).
   */
  engine_plugin: z.boolean().optional(),
  /**
   * M29 C3c (m29-presented-certificate): each listener connector of the inventory sync
   * carries the alias of its assigned certificate (`server_certificate_alias` of the facts).
   * Absent means off, as above: the hub sends it only to a gateway at the release that knows
   * it (`cert_alias_facts` in gateway-labels.ts).
   */
  certificate_alias_facts: z.boolean().optional(),
  /**
   * M34 T2 (connection-security-facts): each connector of the inventory sync carries its
   * security settings (`security` of the facts). Absent means off, as above: the hub sends it
   * only to a gateway at the release that knows it (`connection_security_facts` in
   * gateway-labels.ts).
   */
  connection_security_facts: z.boolean().optional(),
  /**
   * M35 F3a (topology-renew-safe-order): each connector of a channel state carries what the
   * engine counted for it (connectorStateSchema), read from the status answer the poller
   * already has. Absent means off, as above: the hub sends it only to a gateway at the release
   * that knows it (`connector_counters` in gateway-labels.ts).
   */
  connector_counters: z.boolean().optional(),
  /**
   * M35 O2 (topology-script-reader): the gateway reads what the code of this engine's channels
   * uses (code-uses.ts). Absent means off, as above: the hub sends it only to a gateway at the
   * release that knows it (`code_uses` in gateway-labels.ts).
   */
  code_uses: z.boolean().optional(),
  /**
   * M30 L3: the connection profile of the engine's own database (engine-database.ts). Absent
   * means none, as above: the hub sends it only to a gateway at the release that knows it
   * (`engine_database` in gateway-labels.ts).
   */
  database: databaseProfileSchema.optional(),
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
  /**
   * M30 L6: the supporting databases of this gateway (supporting-databases.ts). Absent means
   * none: the hub sends it only to a gateway at the release that knows it
   * (`supporting_databases` in gateway-labels.ts), whose strict schema would refuse it before.
   */
  databases: z
    .array(supportingDatabaseSchema)
    .max(SUPPORTING_DATABASE_LIMITS.maxDatabases)
    .optional(),
  /**
   * M13 CC2: the organization's switch for TLS handshakes to the endpoints of outbound
   * senders (decision 4). Absent means off: the hub leaves it out while it is off, so a
   * config for a gateway built before M13 is unchanged, and sends it only to a gateway at
   * the `tls_probe` feature minimum.
   */
  probe_partner_endpoints: z.boolean().optional(),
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
/**
 * M10 AC6a, agents only: halt (`POST /channels/{id}/_halt`, drops the messages in flight) and
 * the two connector controls (`POST /channels/{id}/connector/{metaDataId}/_start` and
 * `_stop`). Runtime controls like the seven above: controls must be on for the engine.
 */
export const HALT_TOOL = 'channel.halt';
export const CONNECTOR_TOOLS = ['connector.start', 'connector.stop'] as const;
export type ConnectorTool = (typeof CONNECTOR_TOOLS)[number];
export const isConnectorTool = (tool: string): tool is ConnectorTool =>
  (CONNECTOR_TOOLS as readonly string[]).includes(tool);
/** A connector's metaDataId: a non-negative 32-bit integer. 0 is the source connector. */
export const META_DATA_ID_MAX = 2_147_483_647;
export const metaDataIdSchema = z.number().int().min(0).max(META_DATA_ID_MAX);
/**
 * Tools addressed to the gateway itself, not to one of its engines (M8f). Their names start
 * with `gateway.`. `gateway.discover_engine` (M8g) finds a Mirth engine that is not in the
 * gateway's config yet.
 */
export const GATEWAY_TOOLS = [
  'gateway.update',
  'gateway.discover_engine',
  'gateway.run_tls_probe',
] as const;
export type GatewayTool = (typeof GATEWAY_TOOLS)[number];
/** True for a tool name that is addressed to the gateway: it carries no `engine_id`. */
export const isGatewayToolName = (tool: string): boolean => tool.startsWith('gateway.');

/**
 * The body of a signed `command`. `tool` is free text here: the gateway's allowlist decides.
 * A tool named `gateway.*` carries no `engine_id`; every other tool must carry one.
 */
export const commandBodySchema = z
  .strictObject({
    id,
    org_id: id,
    gateway_id: id,
    engine_id: id.optional(),
    tool: z.string().min(1).max(64),
    args: z.record(z.string(), z.unknown()).default({}),
    issued_at: time,
    deadline: time,
    /** `agent` when an agent issued the command (M10), `system` for the inventory sync's
     *  backup (M11 IS1b); absent for a person. */
    issued_by: CommandIssuerSchema.optional(),
    /**
     * M38 C1b: the open code view of the agent that issued it, from the hub's database, never
     * from anything the agent sent. Absent: closed. Only to a gateway at `agent_code_view`.
     */
    code_view: openCodeViewSchema.optional(),
  })
  .refine((body) => body.code_view === undefined || body.issued_by === 'agent', {
    message: 'only an agent command carries a code view',
    path: ['code_view'],
  })
  .refine((body) => isGatewayToolName(body.tool) === (body.engine_id === undefined), {
    message: 'a gateway tool carries no engine_id; every other tool must carry one',
    path: ['engine_id'],
  });
export type CommandBody = z.infer<typeof commandBodySchema>;

/**
 * `gateway.run_tls_probe` (M14 CC7, 0067): the compliance watcher asks a gateway to run its
 * existing TLS probe pass again for some of its engines. Read-only. The arguments are engine
 * ids and nothing else: no host, no port and no partner flag, so Fivo can never point a
 * gateway at an address; the targets and the partner switch stay the gateway's own.
 */
export const RUN_TLS_PROBE_TOOL = 'gateway.run_tls_probe';
/** The first gateway release that knows the tool; an older gateway is not asked. */
export const RUN_TLS_PROBE_MIN_VERSION = '0.1.13';
export const RUN_TLS_PROBE_MAX_ENGINES = 200;
/** The gateway runs at most one forced full pass per engine in this long, whatever is asked. */
export const RUN_TLS_PROBE_MIN_INTERVAL_MS = 60 * 60 * 1000;
/** The request must reach the gateway within this long: it never waits for a later link. */
export const RUN_TLS_PROBE_DEADLINE_SECONDS = 120;
export const runTlsProbeArgsSchema = z.strictObject({
  engine_ids: z
    .array(id)
    .min(1)
    .max(RUN_TLS_PROBE_MAX_ENGINES)
    .refine((ids) => new Set(ids.map((one) => one.toLowerCase())).size === ids.length),
});
export type RunTlsProbeArgs = z.infer<typeof runTlsProbeArgsSchema>;
/**
 * Why an engine of the request is not probed now: its targets are not in memory yet (the
 * gateway just started), a full pass ran within the hour, or the gateway's own switch is off.
 */
export const RUN_TLS_PROBE_SKIP_CODES = ['not_ready', 'rate_limited', 'probe_off'] as const;
export type RunTlsProbeSkipCode = (typeof RUN_TLS_PROBE_SKIP_CODES)[number];
/** The `data` of the answer, sent before any handshake runs: ids and fixed codes only. */
export const runTlsProbeResultSchema = z.strictObject({
  accepted: z.array(id).max(RUN_TLS_PROBE_MAX_ENGINES),
  skipped: z
    .array(z.strictObject({ engine_id: id, code: z.enum(RUN_TLS_PROBE_SKIP_CODES) }))
    .max(RUN_TLS_PROBE_MAX_ENGINES),
});
export type RunTlsProbeResult = z.infer<typeof runTlsProbeResultSchema>;

/** The arguments of `gateway.update`: which release, which installer, and its SHA-256. */
export const UPDATE_INSTALLERS = ['install.sh', 'install.ps1'] as const;
export const gatewayUpdateArgsSchema = z.strictObject({
  version: z.string().regex(/^gateway-v\d{1,5}\.\d{1,5}\.\d{1,5}$/),
  installer: z.enum(UPDATE_INSTALLERS),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
});
export type GatewayUpdateArgs = z.infer<typeof gatewayUpdateArgsSchema>;

/**
 * `gateway.discover_engine` (M8g). The address of an engine to discover: https, a host name
 * or an IP address, and a port that is always written out. No path, no query, no user part.
 */
export const DISCOVERY_BASE_URL =
  /^https:\/\/(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}$/;

/** The port of a discovery address, or undefined when the text is not such an address. */
export function discoveryPort(baseUrl: string): number | undefined {
  if (typeof baseUrl !== 'string' || baseUrl.length > 300 || !DISCOVERY_BASE_URL.test(baseUrl)) {
    return undefined;
  }
  return Number(baseUrl.slice(baseUrl.lastIndexOf(':') + 1));
}

/** Discovery reaches only "Mirth-style" ports: 443, or 8000 to 9999. */
export const isDiscoveryPort = (port: number): boolean =>
  Number.isInteger(port) && (port === 443 || (port >= 8000 && port <= 9999));

/**
 * The arguments of `gateway.discover_engine`. `engine_id` is the id the engine will get; the
 * login is sealed to this gateway with that id bound in (sealing.ts), so Fivo never holds
 * it in plain form. The gateway checks the port again (isDiscoveryPort).
 */
export const discoverEngineArgsSchema = z.strictObject({
  engine_id: id,
  base_url: z.string().max(300).regex(DISCOVERY_BASE_URL),
  credentials: z.strictObject({ enc: base64Url.max(1024), ct: base64Url.max(8192) }),
});
export type DiscoverEngineArgs = z.infer<typeof discoverEngineArgsSchema>;

/**
 * What a successful discovery answers in `result.data`: the SHA-256 of the certificate the
 * engine presented, its server id and its version. Nothing else an engine said.
 *
 * M22 O1: `family`, what the gateway read on the engine about its family (`oie`, `mirth`, or
 * `unclear`). Optional: a gateway built before O1 leaves it out and its discovery still
 * registers the engine (as `mirth`, with the evidence shown as missing in the audit event).
 */
export const discoverEngineResultSchema = z.strictObject({
  fingerprint: z.string().regex(/^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/),
  server_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
  version: z.string().regex(/^[A-Za-z0-9._+-]{1,64}$/),
  family: z.enum(ENGINE_FAMILY_EVIDENCE).optional(),
});
export type DiscoverEngineResult = z.infer<typeof discoverEngineResultSchema>;

/** Why a discovery failed (`result.reason` with status `failed`). Fixed codes, never text. */
export const DISCOVERY_FAILURE_CODES = [
  'unreachable',
  'tls_failed',
  'not_mirth',
  'login_refused',
  'timeout',
  /** M23: the login was sealed for another address. No connection was opened. */
  'address_mismatch',
  /** M23: not the certificate the login was sealed for. The login was not sent. */
  'cert_mismatch',
] as const;
export type DiscoveryFailureCode = (typeof DISCOVERY_FAILURE_CODES)[number];

/** `gateway-v1.2.3` or `1.2.3` as three numbers; undefined when it is neither. */
export function parseGatewayVersion(text: string): [number, number, number] | undefined {
  const found = /^(?:gateway-v)?(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/.exec(text);
  if (found === null) return undefined;
  return [Number(found[1]), Number(found[2]), Number(found[3])];
}

/** True when `candidate` is a strictly newer release than `running`. False if either is unreadable. */
export function isNewerGatewayVersion(candidate: string, running: string): boolean {
  const a = parseGatewayVersion(candidate);
  const b = parseGatewayVersion(running);
  if (a === undefined || b === undefined) return false;
  for (let at = 0; at < 3; at++) {
    const left = a[at] ?? 0;
    const right = b[at] ?? 0;
    if (left !== right) return left > right;
  }
  return false;
}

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
  // gateway.update (M8f)
  'update_disabled',
  'not_newer',
  'update_unsupported',
  // An agent's command above the engine's agent control level (M10); also an automatic
  // certificate install on an engine below change (M15)
  'agent_level',
  // M38 C1a: an agent's channel change while the organization's switch is at No, or on an
  // engine whose channels are locked to AI.
  'ai_channel_changes_off',
  'channel_locked',
  // M15 R3: an install or roll back of a certificate runs or is unfinished on this engine
  // (for gateway.update: on this gateway), or a gateway update is staged or running.
  'renewal_running',
  'update_running',
] as const;
export type RefusalReason = (typeof REFUSAL_REASONS)[number];

/** How a gateway was installed. Written by the installer into the state folder. */
export const INSTALL_KINDS = ['systemd', 'windows-service', 'docker', 'manual'] as const;
export type InstallKind = (typeof INSTALL_KINDS)[number];
/** The install kinds whose updater can take a `gateway.update`. */
export const UPDATABLE_INSTALL_KINDS: readonly InstallKind[] = ['systemd', 'windows-service'];
export const UPDATE_OUTCOMES = ['succeeded', 'rolled_back', 'failed'] as const;

/**
 * Where a gateway runs (M8f), sent in `proof`. Collected by the gateway from its own host:
 * never anything read from an engine. Every field is optional and capped.
 */
export const hostFactsSchema = z.strictObject({
  hostname: z.string().max(255).optional(),
  /** For example `Windows Server 2019 Standard 10.0.17763`. */
  os: z.string().max(128).optional(),
  arch: z.string().max(32).optional(),
  /** Non-internal IPv4 and IPv6 addresses of the host. */
  addresses: z.array(z.string().max(45)).max(16).optional(),
  install_kind: z.enum(INSTALL_KINDS).optional(),
  /** For example `node 26.14.0`. */
  runtime: z.string().max(64).optional(),
  /** Process start, epoch milliseconds. */
  started_at: time.optional(),
  /** The switch on the host: `off` means this gateway refuses `gateway.update`. */
  remote_update: z.enum(['allowed', 'off']).optional(),
  /** What the updater wrote after its last run. */
  last_update: z
    .strictObject({
      version: z.string().max(64),
      outcome: z.enum(UPDATE_OUTCOMES),
      at: time,
    })
    .optional(),
});
export type HostFacts = z.infer<typeof hostFactsSchema>;

const connectorStateSchema = z.strictObject({
  meta_data_id: z.number().int(),
  name: z.string(),
  state: z.string(),
  queued: z.number().int(),
  /**
   * M35 F3a: what the engine counted for this connector, only from a gateway whose signed config
   * says `connector_counters` for the engine. Absent: not reported. Null: the engine gave none.
   */
  received: z.number().int().nullable().optional(),
  sent: z.number().int().nullable().optional(),
  error: z.number().int().nullable().optional(),
  filtered: z.number().int().nullable().optional(),
  lifetime_received: z.number().int().nullable().optional(),
  lifetime_sent: z.number().int().nullable().optional(),
  lifetime_error: z.number().int().nullable().optional(),
  lifetime_filtered: z.number().int().nullable().optional(),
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
  /**
   * M27: the engine's lifetime counters, only from a gateway whose signed config says
   * `lifetime_counters` for the engine. Absent: not reported. Null: the engine gave none.
   */
  lifetime_received: z.number().int().nullable().optional(),
  lifetime_sent: z.number().int().nullable().optional(),
  lifetime_error: z.number().int().nullable().optional(),
  lifetime_filtered: z.number().int().nullable().optional(),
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
    /** Absent from a gateway built before M8f. */
    host: hostFactsSchema.optional(),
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
  /**
   * Only the channels that changed since the last snapshot or delta of that engine. Since
   * 2026-12-15 a gateway sends one on every poll with `engine` set (`changed` and `removed`
   * empty when no channel changed); a delta from the gateway's queue carries no `engine`.
   */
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
    /** Absent for a gateway tool. */
    engine_id: id.optional(),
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
    /** M32 R1: the plugin turn a `plugin_rejected` is about. Absent on every other error. */
    turn: pluginTurnIdSchema.optional(),
  }),
  /** Gateway -> hub: one part of the inventory facts of one engine (inventory.ts). */
  facts: factsPayloadSchema,
  /** Gateway -> hub: one part of the certificate pass of one engine (certificates.ts). */
  certificates: certificatesPayloadSchema,
  /** Gateway -> hub: one part of the TLS probe pass of one engine (tls-probes.ts). */
  tls_probes: tlsProbesPayloadSchema,
  /** Gateway -> hub: one part of the access pass of one engine (access.ts). */
  access: accessPayloadSchema,
  /** Gateway -> hub: deployments of one engine, a list or a change (deployments.ts). */
  deployments: deploymentsPayloadSchema,
  /** Gateway -> hub (M35 O2): what channel code reads and writes (code-uses.ts). */
  code_uses: codeUsesPayloadSchema,
  /** Gateway -> hub: one part of what the gateway read of an engine's plugin (engine-plugin.ts). */
  plugin: pluginPayloadSchema,
  /** Hub -> gateway: one signed rule set for one engine's plugin, passed on unread. */
  plugin_rules: pluginRulesPayloadSchema,
  /** Hub -> gateway: every part of one turn of `plugin` frames is stored. */
  plugin_ack: pluginAckPayloadSchema,
  /** Gateway -> hub: one pass over one engine's own database (engine-database.ts). */
  engine_database: engineDatabasePayloadSchema,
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
/**
 * POST /gateway/goodbye (M12 C): the gateway tells Fivo it is being uninstalled. Exactly
 * these two fields: no host name, no address, no free text. `state_removed` says whether the
 * state folder (keys, certificate) is deleted too, so the same gateway cannot come back.
 */
export const goodbyeRequestSchema = z.strictObject({
  reason: z.literal('uninstall'),
  state_removed: z.boolean(),
});
export type GoodbyeRequest = z.infer<typeof goodbyeRequestSchema>;
/** The answer says only that the mark stands: the same for the first goodbye and a repeat. */
export const goodbyeResponseSchema = z.object({ status: z.literal('recorded') });

// ---- recovery of an expired certificate (M12 D) ---------------------------------------------
// Two requests without a client certificate, as enrollment: the edge refuses an expired
// certificate at the TLS handshake, so the proof is in the body. The gateway signs
// `recoverBytes` (./signing) with the key of its expired certificate.

/** How long a recovery nonce lives, in seconds. */
export const RECOVER_NONCE_TTL_SECONDS = 60;
const gatewayIdField = z.uuid();
/** At least 32 random bytes, base64url. */
const recoverNonceField = z.string().regex(/^[A-Za-z0-9_-]{43,128}$/);
export const recoverChallengeRequestSchema = z.strictObject({ gateway_id: gatewayIdField });
export const recoverChallengeResponseSchema = z.strictObject({
  nonce: recoverNonceField,
  /** Seconds the nonce can still be used. */
  expires_in: z.number().int().positive().max(3600),
});
export const recoverRequestSchema = z.strictObject({
  gateway_id: gatewayIdField,
  nonce: recoverNonceField,
  /** A request for a NEW key: a recovery is also a key rotation. */
  csr: z.string().min(1).max(8192),
  /** ECDSA P-256 with SHA-256 over `recoverBytes`, DER, base64url: by the OLD key. */
  signature: z.string().regex(/^[A-Za-z0-9_-]{16,256}$/),
});
export type RecoverRequest = z.infer<typeof recoverRequestSchema>;
export const recoverResponseSchema = z.strictObject({ certificate: z.string(), chain: z.string() });

export const pollRequestSchema = z.strictObject({ session: z.string().max(128).nullable() });
export const pollResponseSchema = z.object({
  session: z.string().max(128),
  messages: z.array(z.unknown()),
});
export const sendRequestSchema = z.strictObject({
  session: z.string().max(128),
  messages: z.array(z.unknown()).max(256),
});
