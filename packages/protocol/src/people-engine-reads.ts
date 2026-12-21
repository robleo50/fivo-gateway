/**
 * M20 U1: people's engine reads over the api, the read commands of engine-reads.ts.
 *
 *   GET  /orgs/:orgId/engines/:engineId/reads            which reads this person may run now
 *   POST /orgs/:orgId/engines/:engineId/reads/:command   run one; the body is the read's args
 *
 * The command is any `read.*` name; the api checks it against ENGINE_READS at request time,
 * so a new entry there needs no route change. The answer's `result` is the gateway's own,
 * already checked against the read's strict result schema (readResultSchemas).
 */
import { z } from 'zod';
import type { ReadCommand, ReadResult, readArgsSchemas } from './engine-reads';

/** The body of POST .../reads/:command for a read: its strict schema's input (defaults optional). */
export type EngineReadArgs<C extends ReadCommand> = z.input<(typeof readArgsSchemas)[C]>;

const Uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());

/** The path of POST .../reads/:command. The name's shape only; ENGINE_READS decides the rest. */
export const EngineReadParamsSchema = z.object({
  orgId: Uuid,
  engineId: Uuid,
  command: z.string().regex(/^read\.[a-z0-9_]{1,64}$/),
});

/** Why no read can run on an engine now, whatever the person's role. */
export type EngineReadsBlock = 'retired' | 'level_off';

/** GET .../engines/:engineId/reads. */
export interface EngineReadsResponse {
  engineId: string;
  reads: { command: ReadCommand; tier: 0 | 2 }[];
  blocked: EngineReadsBlock | null;
}

/** POST .../reads/:command. `pending`: no answer in time, nothing kept; ask again. */
export type EngineReadResponse<C extends ReadCommand = ReadCommand> = C extends ReadCommand
  ? | { engineId: string; command: C; commandId: string; status: 'done'; result: ReadResult<C> }
    | { engineId: string; command: C; commandId: string; status: 'pending' }
  : never;
