/**
 * M30 L6: the four live reads of the databases beside an engine (`read.database_test`,
 * `read.database_structure`, `read.database_screen`, `read.database_count`).
 *
 * Checks before a connection is opened, in this order:
 *   1. the engine's agent control level is above `off`;
 *   2. the arguments match the read's strict schema;
 *   3. the database is in the signed config and linked to this engine;
 *   4. an agent (or any issuer that is not a person): the database's own switch is on;
 *   5. a screen and the full structure: a person, with the admin mark of the signed command.
 * Then: one connection a database, the self-test, the question, the strict answer schema and,
 * for an agent, the agent data filter.
 *
 * Nothing runs on a timer. The log holds ids, the read, fixed codes and durations: never a
 * name of the customer's database, a word, an address or an argument.
 */
import {
  AGENT_CONTROL_LEVELS,
  DATABASE_COUNT_READ,
  DATABASE_SCREEN_READ,
  DATABASE_STRUCTURE_READ,
  DATABASE_TEST_READ,
  READ_LIMITS,
  SUPPORTING_DATABASE_LIMITS,
  readArgsSchemas,
  readResultSchemas,
  safeReadResult,
} from '@fivo/protocol';
import type {
  DatabaseLogin,
  EngineConfig,
  SupportingDatabase,
  SupportingDatabaseCommand,
  SupportingDatabaseErrorCode,
  SupportingLoginWideKind,
} from '@fivo/protocol';
import type { DatabaseLimits, DatabaseSession, SessionOptions } from './engine-database';
import type { Logger } from './log';
import {
  SupportingFailure,
  confirmedStructure,
  countsFound,
  fullStructure,
  nameStates,
  openSupporting,
  refuseWhenBusy,
  runCount,
  screenerState,
  supportingFailureOf,
  supportingSelfTest,
} from './supporting-database-access';
import type { CountLimits, SupportingSelfTest } from './supporting-database-access';
import { SCREEN_TIME, applySecondLook, screenTable } from './supporting-database-screen';
import type { SecondLook } from './supporting-database-screen';

export interface SupportingDatabasesDeps {
  /**
   * Opens the sealed login this database came with, in memory: the one of the same config as its
   * address and its marks. Undefined when there is none.
   */
  login: (database: SupportingDatabase) => Promise<DatabaseLogin | undefined>;
  now: () => number;
  log: Logger;
  /** Part B (gateway.ts). Absent: every screen says that the second look is not available. */
  secondLook?: SecondLook;
  /** Tests: lower limits, the statements as they are sent, another name of the screener. */
  limits?: Partial<DatabaseLimits>;
  countLimits?: CountLimits;
  trace?: SessionOptions['trace'];
  screener?: string;
}

export type SupportingReadOutcome =
  | { status: 'ok'; data: Record<string, unknown> }
  | { status: 'refused'; reason: 'agent_control_off' | 'read_not_enabled' | 'bad_args' }
  | { status: 'failed'; reason: 'bad_answer' | 'result_too_large' };

type Args = Record<string, unknown> & { database_id: string; admin?: true };
/** An answer without its head: the fields every read has, and those of the one asked. */
interface Part extends Record<string, unknown> {
  outcome: 'ok' | 'login_too_wide' | 'failed';
  code?: SupportingDatabaseErrorCode;
  sqlstate?: string;
  too_wide?: SupportingLoginWideKind[];
}

interface Remembered {
  /** What the numbers were read with: another config asks again. */
  basis: string;
  at: number;
  data: Part;
}

export class SupportingDatabases {
  readonly #deps: SupportingDatabasesDeps;
  #databases = new Map<string, SupportingDatabase>();
  readonly #busy = new Set<string>();
  readonly #memory = new Map<string, Remembered>();
  #turn = 0;

  constructor(deps: SupportingDatabasesDeps) {
    this.#deps = deps;
  }

  /** The databases of the signed config. Nothing is opened here. */
  configure(databases: readonly SupportingDatabase[]): void {
    this.#databases = new Map(databases.map((database) => [database.database_id, database]));
    for (const key of this.#memory.keys()) {
      const id = (JSON.parse(key) as [string, string])[0];
      if (!this.#databases.has(id)) this.#memory.delete(key);
    }
  }

  async read(
    engine: EngineConfig,
    command: SupportingDatabaseCommand,
    rawArgs: unknown,
    issuedBy?: string,
  ): Promise<SupportingReadOutcome> {
    const level = engine.agent_control_level;
    if (
      typeof level !== 'string' ||
      !(AGENT_CONTROL_LEVELS as readonly string[]).includes(level) ||
      level === 'off'
    ) {
      return { status: 'refused', reason: 'agent_control_off' };
    }
    const parsed = readArgsSchemas[command].safeParse(rawArgs);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    const args = parsed.data as Args;
    const database = this.#databases.get(args.database_id);
    // Not in the config and not linked to this engine read alike: neither says which.
    if (database === undefined || !database.engine_ids.includes(engine.engine_id)) {
      return { status: 'refused', reason: 'read_not_enabled' };
    }
    const person = issuedBy === undefined;
    if (!person && !database.agents_may_ask) {
      return { status: 'refused', reason: 'read_not_enabled' };
    }
    const admin = person && args.admin === true;
    const adminsOnly =
      command === DATABASE_SCREEN_READ ||
      (command === DATABASE_STRUCTURE_READ && args.view === 'full');
    if (adminsOnly && !admin) return { status: 'refused', reason: 'read_not_enabled' };

    const started = performance.now();
    const head = {
      database_id: database.database_id,
      at: this.#deps.now(),
      ...(command === DATABASE_COUNT_READ ? { count_id: args.count_id } : {}),
      // What it is asked with: the marks of this same `database`, whatever config comes next.
      ...(admin && (command === DATABASE_TEST_READ || command === DATABASE_SCREEN_READ)
        ? { tested: database.marks }
        : {}),
    };
    const part: Part = await this.#ask(database, command, args, admin);
    const checked = readResultSchemas[command].safeParse({ ...head, ...part });
    if (!checked.success) {
      this.#deps.log.warn('read.failed', { read: command, code: 'bad_answer' });
      return { status: 'failed', reason: 'bad_answer' };
    }
    let data = checked.data as Record<string, unknown>;
    if (!person) {
      const safe = safeReadResult(command, data);
      data = safe.value;
      if (safe.unlisted.length > 0) {
        this.#deps.log.warn('read.unlisted_fields', {
          read: command,
          fields: safe.unlisted.length,
        });
      }
    }
    this.#deps.log.info('supporting_database.read', {
      engine_id: engine.engine_id,
      database_id: database.database_id,
      read: command,
      outcome: part.outcome,
      code: part.code,
      sqlstate: part.sqlstate,
      too_wide: part.too_wide?.length,
      took_ms: Math.round(performance.now() - started),
    });
    if (Buffer.byteLength(JSON.stringify(data), 'utf8') > READ_LIMITS.maxResultBytes) {
      return { status: 'failed', reason: 'result_too_large' };
    }
    return { status: 'ok', data };
  }

  /** The answer without its head. Never throws: a failure is a fixed code. */
  async #ask(
    database: SupportingDatabase,
    command: SupportingDatabaseCommand,
    args: Args,
    admin: boolean,
  ): Promise<Part> {
    const id = database.database_id;
    const remembered =
      command === DATABASE_COUNT_READ ? this.#remembered(database, args) : undefined;
    if (remembered !== undefined) return remembered;
    // One connection a database. A question that finds one open is not queued behind it.
    if (this.#busy.has(id)) return { outcome: 'failed', code: 'busy' };
    this.#busy.add(id);
    let session: DatabaseSession | undefined;
    const asked = performance.now();
    // A screen leaves time for the second look before the hub stops waiting.
    const limits: Partial<DatabaseLimits> = {
      ...(command === DATABASE_SCREEN_READ
        ? { connectMs: SCREEN_TIME.connectMs, totalMs: SCREEN_TIME.databaseMs }
        : {}),
      ...this.#deps.limits,
    };
    try {
      if (database.system !== 'postgres') throw new SupportingFailure('not_supported');
      const login = await this.#deps.login(database).catch(() => undefined);
      if (login === undefined) throw new SupportingFailure('no_login');
      const started = performance.now();
      session = await openSupporting(database, login, {
        limits,
        ...(this.#deps.trace === undefined ? {} : { trace: this.#deps.trace }),
      });
      this.#turn += 1;
      const test = await supportingSelfTest(session, database, {
        turn: this.#turn,
        ...(this.#deps.screener === undefined ? {} : { screener: this.#deps.screener }),
      });
      if (test.tooWide.length > 0) {
        return {
          outcome: 'login_too_wide',
          code: 'login_too_wide',
          too_wide: test.tooWide,
          ...(admin ? { wide_names: test.wideNames } : {}),
        };
      }
      switch (command) {
        case DATABASE_TEST_READ:
          return {
            outcome: 'ok',
            took_ms: Math.round(performance.now() - started),
            server_version_num: test.versionNum,
            from_copy: test.fromCopy,
            screener: await screenerState(session, this.#deps.screener),
            counts: await countsFound(session, database, test.versionNum, this.#deps.countLimits),
            public_definer_functions: test.publicDefinerFunctions,
          };
        case DATABASE_STRUCTURE_READ:
          return { outcome: 'ok', ...(await this.#structure(session, database, args)) };
        case DATABASE_COUNT_READ:
          return await this.#count(session, database, args, test);
        default:
          return await this.#screen(session, args, test, asked);
      }
    } catch (error) {
      const failure = supportingFailureOf(error);
      return {
        outcome: 'failed',
        code: failure.code,
        ...(failure.sqlstate === undefined ? {} : { sqlstate: failure.sqlstate }),
      };
    } finally {
      await session?.close();
      this.#busy.delete(id);
    }
  }

  async #structure(
    session: DatabaseSession,
    database: SupportingDatabase,
    args: Args,
  ): Promise<Record<string, unknown>> {
    if (args.view === 'full') {
      return {
        ...(await fullStructure(
          session,
          args.after as { schema: string; table: string } | undefined,
        )),
      };
    }
    if (args.view === 'names') {
      return { names: await nameStates(session, args.names as { table: string }[]) };
    }
    return { ...(await confirmedStructure(session, database)) };
  }

  async #screen(
    session: DatabaseSession,
    args: Args,
    test: SupportingSelfTest,
    asked: number,
  ): Promise<Part> {
    const { screener } = this.#deps;
    const state = await screenerState(session, screener);
    if (state !== 'ready') {
      throw new SupportingFailure(state === 'missing' ? 'screener_missing' : 'screener_changed');
    }
    await refuseWhenBusy(session, test.versionNum);
    const columns = await screenTable(
      session,
      { schema: args.schema as string, table: args.table as string },
      {
        ...(screener === undefined ? {} : { screener }),
        ...(args.patient_columns === undefined
          ? {}
          : { patientColumns: args.patient_columns as string[] }),
      },
    );
    // The second look needs no database: the connection is given back first.
    await session.close();
    const looked = await applySecondLook(
      columns,
      this.#deps.secondLook,
      SCREEN_TIME.wholeMs - Math.round(performance.now() - asked),
    );
    return { outcome: 'ok', second_look: looked.state, columns: looked.columns };
  }

  // -------------------------------------------------------------------------------------------
  // Counts and their memory

  #basis(database: SupportingDatabase): string {
    return JSON.stringify([
      database.host,
      database.port,
      database.database,
      database.columns,
      database.counts,
    ]);
  }

  #remembered(database: SupportingDatabase, args: Args): Part | undefined {
    const found = this.#memory.get(JSON.stringify([database.database_id, args.count_id]));
    if (found === undefined || found.basis !== this.#basis(database)) return undefined;
    const age = performance.now() - found.at;
    if (age >= SUPPORTING_DATABASE_LIMITS.memoryMs) return undefined;
    return { ...found.data, memory_age_s: Math.floor(age / 1000) };
  }

  async #count(
    session: DatabaseSession,
    database: SupportingDatabase,
    args: Args,
    test: SupportingSelfTest,
  ): Promise<Part> {
    const count = database.counts.find((known) => known.count_id === args.count_id);
    if (count === undefined) throw new SupportingFailure('not_confirmed');
    const numbers = await runCount(
      session,
      database,
      count,
      test.versionNum,
      this.#deps.countLimits,
    );
    const data: Part = { outcome: 'ok', from_copy: test.fromCopy, ...numbers };
    this.#memory.set(JSON.stringify([database.database_id, count.count_id]), {
      basis: this.#basis(database),
      at: performance.now(),
      data,
    });
    return data;
  }
}
