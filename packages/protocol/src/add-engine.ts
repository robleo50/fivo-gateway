/**
 * M23: the contract of adding an engine through MCP (D-187), shared by the api (the two
 * tools), Fivo Connect (the program on the person's PC) and the gateway.
 *
 * Two calls of `fivo_add_engine` on Fivo's own server:
 *   1. without `prepared`: Fivo checks the agent's standing permission and answers
 *      `login_needed` with what a login must be sealed to. Nothing is asked of a gateway.
 *   2. with `prepared`: the same request again, and the login sealed with `sealCredentials`
 *      (address inside). Answers `started`; `fivo_engine_setup_status` says how it goes.
 * Fivo Connect makes both calls for the agent. No field here ever takes a plain user name or
 * password, and the shapes are strict, so an extra field is refused, not ignored.
 */
import { z } from 'zod';
import { DISCOVERY_BASE_URL } from './messages';

const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
const base64Url = z.string().regex(/^[A-Za-z0-9_-]+$/);

/** `AA:BB:...`, 32 bytes. Upper case is the stored form; compare without regard to case. */
export const certSha256Schema = z.string().regex(/^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/);

/** The starting levels there are (D-187). `change` and `full` are a person's step, per engine. */
export const ADD_ENGINE_LEVELS = ['off', 'operate'] as const;

/** The part of the request that the agent gives, on both servers. */
export const addEngineRequestShape = {
  name: z.string().trim().min(1).max(200),
  /** `https://host:port` and nothing else; port 443 or 8000 to 9999. */
  address: z.string().max(300).regex(DISCOVERY_BASE_URL),
  /** Left out: the one linked gateway of the permission. More than one: refused with the list. */
  gatewayId: uuid.optional(),
  facilityId: uuid.optional(),
  organizationId: uuid.optional(),
  /** Starting settings lower than the permission's. Left out: the permission's. */
  controls: z.boolean().optional(),
  agentLevel: z.enum(ADD_ENGINE_LEVELS).optional(),
  /** The written approval of a customer for its engine, when the permission asks for one. */
  approvalReference: z.string().trim().min(1).max(200).optional(),
  reason: z.string().trim().min(1).max(200),
};

/** `fivo_add_engine` on Fivo's own server. */
export const addEngineInputSchema = z.strictObject({
  ...addEngineRequestShape,
  prepared: z
    .strictObject({
      engineId: uuid,
      sealedLogin: z.strictObject({ enc: base64Url.max(1024), ct: base64Url.max(8192) }),
    })
    .optional(),
});
export type AddEngineInput = z.infer<typeof addEngineInputSchema>;

/** One object with optional parts: an MCP output schema must be an object at its top. */
export const addEngineOutputSchema = z.strictObject({
  status: z.enum(['login_needed', 'started']),
  engineId: uuid,
  organizationId: uuid,
  gatewayId: uuid,
  /** With `login_needed`: the gateway's public X25519 key (raw, base64url) and the time limit. */
  sealingPublicKey: base64Url.length(43).optional(),
  expiresAt: z.string().optional(),
  /** With `started`. */
  commandId: uuid.optional(),
  deadlineAt: z.string().optional(),
  summary: z.string(),
});
export type AddEngineOutput = z.infer<typeof addEngineOutputSchema>;

/** The steps of a setup, in order. E1 fills the first three, E3 the rest. */
export const ENGINE_SETUP_STEPS = [
  'find',
  'register',
  'settings',
  'channels',
  'backups',
  'certificates',
  'compliance',
] as const;
export type EngineSetupStep = (typeof ENGINE_SETUP_STEPS)[number];

/** `not_known`: the answer was lost. Never shown as "nothing happened". */
export const ENGINE_SETUP_STATES = [
  'waiting',
  'running',
  'done',
  'failed',
  'skipped',
  'not_known',
] as const;

export const engineSetupStatusInputSchema = z.strictObject({
  engineId: uuid,
  organizationId: uuid.optional(),
});

export const engineSetupStatusOutputSchema = z.strictObject({
  engineId: uuid,
  organizationId: uuid,
  gatewayId: uuid,
  state: z.enum(['running', 'done', 'done_with_problems', 'failed', 'not_known']),
  steps: z.array(
    z.strictObject({
      step: z.enum(ENGINE_SETUP_STEPS),
      state: z.enum(ENGINE_SETUP_STATES),
      /** A fixed code when it failed, was skipped or is not known. Never an engine's own text. */
      code: z.string().nullable(),
      /** How many of how many, where a step counts (channels, backups). */
      done: z.number().int().nullable(),
      total: z.number().int().nullable(),
    }),
  ),
  /** Set once the engine is registered. */
  engine: z
    .strictObject({
      name: z.string(),
      family: z.string(),
      version: z.string().nullable(),
      serverId: z.string(),
      certSha256: z.string(),
      controls: z.boolean(),
      agentLevel: z.string(),
    })
    .nullable(),
  /** The engine that already has this server id, only when the agent may see it. */
  existingEngine: z.strictObject({ id: uuid, name: z.string() }).nullable(),
  summary: z.string(),
});
export type EngineSetupStatus = z.infer<typeof engineSetupStatusOutputSchema>;
