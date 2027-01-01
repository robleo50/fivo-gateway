/**
 * M30 L3: the scheduled pass over an engine's own database, and the live read of one recipe.
 *
 *   - The fast set (reachable, connections, locks, slow_queries, queue_age) every five
 *     minutes; the slow set (storage, disk, pruning) on the first pass and then every hour. In
 *     it a channel past its message limit is counted at most every six hours (M40).
 *   - At the gateway's start each engine begins at its own offset inside the interval, from a
 *     hash of its id, so no two engines start together. A connection that is set or changed
 *     later starts within seconds, with both sets, whatever wait was running (M40).
 *   - One timer per engine: setting it always clears the one before.
 *   - A pass never overlaps itself or a live read: one connection per engine at a time. A slow
 *     or failing database doubles the wait, up to an hour.
 *   - What a pass found about a connection that was changed or removed meanwhile is dropped: it
 *     is not sent and does not set the wait. The changed one gets its own pass right after.
 *   - The pass does not use the engine's web service at all, so it runs when the engine does
 *     not answer: "database up, engine down" is one of the questions.
 *
 * Only the engine id, fixed codes, counts and durations are logged.
 */
import { createHash } from 'node:crypto';
import {
  AGENT_CONTROL_LEVELS,
  DATABASE_FAST_RECIPES,
  DATABASE_OLDER_THAN,
  DATABASE_SLOW_RECIPES,
  ENGINE_DATABASE_LIMITS,
  ENGINE_DATABASE_READ,
  ENGINE_DATABASE_READ_INVENTORY,
  engineDatabasePayloadSchema,
  engineDatabaseReadArgsSchema,
  engineDatabaseReadResultSchema,
  safeAnswer,
  safeScope,
  stringLeaves,
} from '@fivo/protocol';
import type {
  DatabaseLogin,
  DatabaseLoginFacts,
  DatabaseProfile,
  DatabaseRecipe,
  EngineConfig,
  EngineDatabasePass,
  EngineDatabaseReadResult,
  RecipeAnswer,
  SafeKind,
} from '@fivo/protocol';
import { z } from 'zod';
import {
  DatabaseSession,
  failureOf,
  needsChannels,
  runOlderThan,
  runRecipe,
  selfTest,
} from './engine-database';
import type {
  CountMade,
  DatabaseLimits,
  PruneLimits,
  RecipeContext,
  SelfTest,
  SessionOptions,
} from './engine-database';
import type { FileSystem } from './engine-database-disk';
import type { Logger } from './log';

type Limits = DatabaseLimits;

export interface EngineDatabaseDeps {
  /** Opens the engine's sealed database login, in memory. Undefined when there is none. */
  login: (engineId: string) => Promise<DatabaseLogin | undefined>;
  send: (payload: EngineDatabasePass) => Promise<boolean>;
  now: () => number;
  log: Logger;
  limits?: Partial<Limits>;
  trace?: SessionOptions['trace'];
  /** M40: the pruning limits of the engine's channels, from the newest inventory read. */
  pruneLimits?: (engineId: string) => PruneLimits | undefined;
  /** Tests choose the drives; the gateway uses the real file system. */
  files?: FileSystem;
}

interface Memory {
  profile: DatabaseProfile;
  timer: NodeJS.Timeout | undefined;
  /** The profile was set or changed and no pass has begun with it yet. */
  changed: boolean;
  pass: number;
  /** When the slow set last ran (this gateway's clock); 0 is never. */
  slowAt: number;
  /** The last slow set had no usable limits: it runs again as soon as there are some. */
  limitsMissing: boolean;
  /** The counts past the limit made on this connection: a changed one starts an empty map. */
  counts: Map<string, CountMade>;
  /** Intervals to wait on top of one, after a slow or failed pass. */
  backoff: number;
}

/** Where inside the interval an engine's passes start: the same for an id, spread over ids. */
export function passOffsetMs(engineId: string, intervalMs: number): number {
  const digest = createHash('sha256').update(engineId).digest();
  return digest.readUInt32BE(0) % intervalMs;
}

/** A connection that was just set or changed is tried this soon, plus a small spread. */
export const CHANGED_START_MS = 1_000;
const CHANGED_SPREAD_MS = 2_000;

const BACKOFF_CODES = new Set([
  'connect_failed',
  'connect_timeout',
  'statement_timeout',
  'lock_timeout',
  'time_limit',
  // Nothing changes until a person acts, and a refused sign-in every five minutes would fill
  // the customer's log: these wait longer too. A changed profile ends the wait.
  'auth_failed',
  'tls_failed',
  'tls_not_offered',
  'certificate_mismatch',
  'no_login',
  'login_too_wide',
]);

export type DatabaseReadOutcome =
  | { status: 'ok'; data: EngineDatabaseReadResult }
  | { status: 'refused'; reason: 'agent_control_off' | 'bad_args' }
  | { status: 'failed'; reason: 'bad_answer' };

const readScope = safeScope(
  Object.fromEntries(
    Object.entries(ENGINE_DATABASE_READ_INVENTORY).flatMap(([kind, paths]) =>
      paths.map((path) => [path, kind as SafeKind] as const),
    ),
  ),
  stringLeaves(z.toJSONSchema(engineDatabaseReadResultSchema, { io: 'output' })),
);

export class EngineDatabaseSync {
  readonly #deps: EngineDatabaseDeps;
  readonly #limits: Limits;
  readonly #engines = new Map<string, Memory>();
  /** Engines with a connection open now. By id, so a removed and re-added engine is one. */
  readonly #busy = new Set<string>();
  /** The gateway's first config was taken: what comes after it is a change. */
  #started = false;

  constructor(deps: EngineDatabaseDeps) {
    this.#deps = deps;
    this.#limits = { ...ENGINE_DATABASE_LIMITS, ...deps.limits };
  }

  /** The engines of the signed config. One without a `database` profile has no pass. */
  configure(engines: readonly EngineConfig[]): void {
    const seen = new Set<string>();
    const first = !this.#started;
    this.#started = true;
    for (const engine of engines) {
      if (engine.database === undefined) continue;
      seen.add(engine.engine_id);
      const known = this.#engines.get(engine.engine_id);
      if (known !== undefined) {
        // A new profile (an address, a TLS choice, a login sealed again) is tried now, not at
        // the end of a wait that an earlier one earned.
        if (JSON.stringify(known.profile) !== JSON.stringify(engine.database)) {
          known.profile = engine.database;
          known.changed = true;
          known.backoff = 0;
          known.slowAt = 0;
          known.counts = new Map();
          this.#scheduleSoon(engine.engine_id, known);
        }
        continue;
      }
      const memory: Memory = {
        profile: engine.database,
        timer: undefined,
        changed: !first,
        pass: 0,
        slowAt: 0,
        limitsMissing: false,
        counts: new Map(),
        backoff: 0,
      };
      this.#engines.set(engine.engine_id, memory);
      if (first) {
        this.#schedule(
          engine.engine_id,
          memory,
          passOffsetMs(engine.engine_id, this.#limits.fastIntervalMs),
        );
      } else this.#scheduleSoon(engine.engine_id, memory);
    }
    for (const [engineId, memory] of this.#engines) {
      if (seen.has(engineId)) continue;
      clearTimeout(memory.timer);
      this.#engines.delete(engineId);
    }
  }

  /** Intervals an engine waits on top of one, after a slow or failed pass (tests read it). */
  backoffOf(engineId: string): number | undefined {
    return this.#engines.get(engineId)?.backoff;
  }

  stop(): void {
    for (const memory of this.#engines.values()) clearTimeout(memory.timer);
    this.#engines.clear();
  }

  #context(engineId: string, counts: RecipeContext['counts']): RecipeContext {
    return {
      ...(counts === undefined ? {} : { counts }),
      engineId,
      now: this.#deps.now,
      pruneLimits: this.#deps.pruneLimits?.(engineId),
      ...(this.#deps.files === undefined ? {} : { files: this.#deps.files }),
    };
  }

  /** Whether the engine's pruning limits were read recently enough to count with. */
  #limitsUsable(engineId: string, now: number): boolean {
    const at = this.#deps.pruneLimits?.(engineId)?.at;
    return at !== undefined && Math.abs(now - at) <= this.#limits.pruneLimitsMaxAgeMs;
  }

  /** Sets the engine's one timer: a timer that was running is cleared. */
  #schedule(engineId: string, memory: Memory, delayMs: number): void {
    clearTimeout(memory.timer);
    memory.timer = setTimeout(() => {
      void this.tick(engineId);
    }, delayMs);
    memory.timer.unref();
  }

  #scheduleSoon(engineId: string, memory: Memory): void {
    this.#schedule(engineId, memory, CHANGED_START_MS + passOffsetMs(engineId, CHANGED_SPREAD_MS));
  }

  /** One turn of an engine's timer: a pass, then the next turn. */
  async tick(engineId: string): Promise<EngineDatabasePass | undefined> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined) return undefined;
    let pass: EngineDatabasePass | undefined;
    try {
      pass = await this.runPass(engineId);
    } finally {
      if (this.#engines.get(engineId) === memory) {
        // Changed during the pass, or the turn found a read or an older pass running.
        if (memory.changed) this.#scheduleSoon(engineId, memory);
        else this.#schedule(engineId, memory, this.#limits.fastIntervalMs * (1 + memory.backoff));
      }
    }
    return pass;
  }

  /**
   * One pass, sent as one frame. Undefined when the engine has no profile or a pass or a read
   * is running (nothing overlaps), and when the profile was changed or removed meanwhile.
   * Never throws.
   */
  async runPass(engineId: string): Promise<EngineDatabasePass | undefined> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined || this.#busy.has(engineId)) return undefined;
    this.#busy.add(engineId);
    memory.changed = false;
    const started = performance.now();
    const now = this.#deps.now();
    // After a start the first pass can come before the first inventory read; the counts then do
    // not wait an hour for the next slow set.
    const usable = this.#limitsUsable(engineId, now);
    const slow =
      memory.slowAt === 0 ||
      now - memory.slowAt >= this.#limits.slowIntervalMs ||
      (memory.limitsMissing && usable);
    const recipes: DatabaseRecipe[] = [
      ...DATABASE_FAST_RECIPES,
      ...(slow ? DATABASE_SLOW_RECIPES : []),
    ];
    memory.pass += 1;
    let pass: EngineDatabasePass = {
      engine_id: engineId,
      pass: memory.pass,
      at: now,
      sets: slow ? ['fast', 'slow'] : ['fast'],
      took_ms: 0,
      outcome: 'failed',
    };
    try {
      const run = await this.#run(engineId, memory, recipes, slow);
      pass = { ...pass, ...run };
    } finally {
      this.#busy.delete(engineId);
    }
    if (this.#engines.get(engineId) !== memory || memory.changed) {
      this.#deps.log.info('engine_database.pass_dropped', { engine_id: engineId });
      return undefined;
    }
    pass.took_ms = Math.round(performance.now() - started);
    // A slow or unreachable database is asked less often; a quick pass ends the wait.
    const strained =
      pass.took_ms > this.#limits.slowPassMs ||
      (pass.code !== undefined && BACKOFF_CODES.has(pass.code)) ||
      Object.values(pass.recipes ?? {}).some(
        (answer) =>
          answer !== undefined &&
          answer.status === 'failed' &&
          BACKOFF_CODES.has((answer as { code: string }).code),
      );
    memory.backoff = strained
      ? Math.min(this.#limits.maxBackoff - 1, Math.max(1, memory.backoff * 2))
      : 0;
    if (slow && pass.outcome === 'ok') {
      memory.slowAt = now;
      memory.limitsMissing = !usable;
    }
    this.#deps.log[pass.outcome === 'ok' ? 'info' : 'warn']('engine_database.pass', {
      engine_id: engineId,
      outcome: pass.outcome,
      code: pass.code,
      sqlstate: pass.sqlstate,
      took_ms: pass.took_ms,
      channels: pass.channels?.listed,
      not_granted: pass.channels?.not_granted,
      too_wide: pass.too_wide?.length,
    });
    // The strict schema is the last wall: a frame with a field not named is never sent.
    const checked = engineDatabasePayloadSchema.safeParse(pass);
    if (!checked.success) {
      this.#deps.log.error('engine_database.bad_frame', { engine_id: engineId });
      return undefined;
    }
    await this.#deps.send(checked.data);
    return checked.data;
  }

  async #run(
    engineId: string,
    memory: Memory,
    recipes: readonly DatabaseRecipe[],
    sizes: boolean,
  ): Promise<Partial<EngineDatabasePass>> {
    const opened = await this.#open(engineId, memory, sizes);
    if ('failed' in opened) return opened.failed;
    const { session, test } = opened;
    try {
      const answers: Record<string, RecipeAnswer> = {};
      const context = this.#context(engineId, memory.counts);
      for (const recipe of recipes) {
        answers[recipe] = await runRecipe(recipe, session, test, this.#limits, context);
      }
      return {
        outcome: 'ok',
        login: test.login,
        channels: test.coverage,
        public_can_create: test.publicCanCreate,
        recipes: answers,
      };
    } finally {
      await session.close();
    }
  }

  /** Connects and runs the self-test. A login that is refused never gets a session back. */
  async #open(
    engineId: string,
    memory: Memory,
    sizes: boolean,
  ): Promise<
    { session: DatabaseSession; test: SelfTest } | { failed: Partial<EngineDatabasePass> }
  > {
    // Known as soon as the login's roles are read: said also when something after it fails.
    let seen: DatabaseLoginFacts | undefined;
    const failed = (error: unknown): { failed: Partial<EngineDatabasePass> } => {
      const failure = failureOf(error);
      return {
        failed: {
          outcome: 'failed',
          code: failure.code,
          ...(seen === undefined ? {} : { login: seen }),
          ...(failure.sqlstate === undefined ? {} : { sqlstate: failure.sqlstate }),
        },
      };
    };
    if (memory.profile.system !== 'postgres') {
      return { failed: { outcome: 'failed', code: 'not_supported' } };
    }
    let login: DatabaseLogin | undefined;
    try {
      login = await this.#deps.login(engineId);
    } catch {
      login = undefined;
    }
    if (login === undefined) return { failed: { outcome: 'failed', code: 'no_login' } };
    let session: DatabaseSession;
    try {
      session = await DatabaseSession.open(memory.profile, login, {
        limits: this.#limits,
        ...(this.#deps.trace === undefined ? {} : { trace: this.#deps.trace }),
      });
    } catch (error) {
      return failed(error);
    }
    let test: SelfTest;
    try {
      test = await selfTest(session, {
        sizes,
        limits: this.#limits,
        onLogin: (facts) => {
          seen = facts;
        },
      });
    } catch (error) {
      await session.close();
      return failed(error);
    }
    if (test.tooWide.length > 0) {
      // Closed before anything else: no recipe runs on a login that can write or administer.
      await session.close();
      return {
        failed: {
          outcome: 'login_too_wide',
          code: 'login_too_wide',
          too_wide: test.tooWide,
          login: test.login,
          public_can_create: test.publicCanCreate,
        },
      };
    }
    return { session, test };
  }

  /**
   * A live read: one recipe of the list, by name. The engine's agent control level, the
   * issuer and the L1 filter apply as for any read (ReadRunner calls this for
   * `read.engine_database`). Never throws.
   */
  async read(engine: EngineConfig, args: unknown, issuedBy?: string): Promise<DatabaseReadOutcome> {
    const level = (engine as Record<string, unknown>).agent_control_level;
    if (
      typeof level !== 'string' ||
      !(AGENT_CONTROL_LEVELS as readonly string[]).includes(level) ||
      level === 'off'
    ) {
      return { status: 'refused', reason: 'agent_control_off' };
    }
    const parsed = engineDatabaseReadArgsSchema.safeParse(args);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    const { recipe } = parsed.data;
    const base = { recipe, at: this.#deps.now() };
    const memory = this.#engines.get(engine.engine_id);
    let data: EngineDatabaseReadResult;
    if (memory === undefined) data = { ...base, outcome: 'failed', code: 'not_supported' };
    else if (this.#busy.has(engine.engine_id)) data = { ...base, outcome: 'failed', code: 'busy' };
    else {
      this.#busy.add(engine.engine_id);
      try {
        const opened = await this.#open(engine.engine_id, memory, recipe === 'storage');
        if ('failed' in opened) {
          const { outcome, code, sqlstate, too_wide: tooWide, login } = opened.failed;
          const publicCanCreate = opened.failed.public_can_create;
          data = {
            ...base,
            outcome: outcome ?? 'failed',
            ...(code === undefined ? {} : { code }),
            ...(sqlstate === undefined ? {} : { sqlstate }),
            ...(tooWide === undefined ? {} : { too_wide: tooWide }),
            ...(login === undefined ? {} : { login }),
            ...(publicCanCreate === undefined ? {} : { public_can_create: publicCanCreate }),
          };
        } else {
          try {
            const { channel_id: channelId, days, errored } = parsed.data;
            const answer =
              recipe === DATABASE_OLDER_THAN
                ? // All three are there: the arguments' schema refuses the recipe without them.
                  await runOlderThan(
                    opened.session,
                    opened.test,
                    { channelId: channelId ?? '', days: days ?? 0, errored: errored === true },
                    this.#limits,
                  )
                : await runRecipe(
                    recipe,
                    opened.session,
                    opened.test,
                    this.#limits,
                    this.#context(engine.engine_id, 'never'),
                  );
            data = {
              ...base,
              outcome: 'ok',
              login: opened.test.login,
              public_can_create: opened.test.publicCanCreate,
              ...(recipe === DATABASE_OLDER_THAN || needsChannels(recipe)
                ? { channels: opened.test.coverage }
                : {}),
              answer,
            };
          } finally {
            await opened.session.close();
          }
        }
      } finally {
        this.#busy.delete(engine.engine_id);
      }
    }
    const checked = engineDatabaseReadResultSchema.safeParse(data);
    if (!checked.success) {
      this.#deps.log.warn('read.failed', { read: ENGINE_DATABASE_READ, code: 'bad_answer' });
      return { status: 'failed', reason: 'bad_answer' };
    }
    let result = checked.data;
    if (issuedBy !== undefined) {
      // M30 L1: an agent's (or an unknown issuer's) answer goes through the filter. Every
      // string of this answer is pinned by its schema, so the filter changes nothing; a
      // string that ever is not would be hidden as unchecked, and counted here.
      const safe = safeAnswer(result, readScope);
      result = safe.value;
      if (safe.unlisted.length > 0) {
        this.#deps.log.warn('read.unlisted_fields', {
          read: ENGINE_DATABASE_READ,
          fields: safe.unlisted.length,
        });
      }
    }
    this.#deps.log.info('engine_database.read', {
      engine_id: engine.engine_id,
      recipe,
      outcome: result.outcome,
      code: result.code,
    });
    return { status: 'ok', data: result };
  }
}
