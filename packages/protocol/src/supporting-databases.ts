/**
 * M30 L6 (openspec/changes/m30-supporting-databases): the contracts of the databases beside an
 * engine. A supporting database is PostgreSQL, belongs to one gateway and is linked to one or
 * more engines of it. The gateway answers four live reads about it: a test, its structure, a
 * screen of one table's columns, and an approved count.
 *
 * What an agent can be answered holds confirmed names, numbers and fixed codes. The full
 * structure and a screen are for a person who is an admin (`admin` in the signed arguments);
 * every open string of those answers is `opaque` in the agent data filter.
 */
import { z } from 'zod';
import { DATABASE_ERROR_CODES, DATABASE_SYSTEMS, databaseTlsSchema } from './engine-database';
import type { Sealed } from './messages';
import { SUPPORTING_DATABASES_RELEASED } from './supporting-databases-release';
import { SealError, openSupportingLogin, sealSupportingLogin } from './sealing';
import type { SupportingLoginBinding } from './sealing';

const base64Url = z.string().regex(/^[A-Za-z0-9_-]+$/);
const id = z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/);
const time = z.number().int().nonnegative();
const count = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const sqlState = z.string().regex(/^[0-9A-Z]{5}$/);

/** The gateway feature (gateway-labels.ts). */
export const SUPPORTING_DATABASES_FEATURE = 'supporting_databases' as const;

/**
 * While the feature is not released (supporting-databases-release.ts): the one code and the one
 * sentence of every refusal, for a person, an agent, the gateway's answer and its CLI.
 */
export const SUPPORTING_DATABASES_NOT_RELEASED = 'supporting_databases_not_released' as const;
export const SUPPORTING_DATABASES_NOT_RELEASED_SENTENCE =
  'Supporting databases are not available yet.';

/** The tools of this feature. A call to one is answered on /mcp and /mcp/code alike. */
export const SUPPORTING_DATABASE_TOOLS: readonly string[] = [
  'fivo_list_supporting_databases',
  'fivo_check_database_structure',
  'fivo_count_database_rows',
];

/** Whether a tool is in a tool list and in a search: all are, but those of this feature. */
export const isOfferedTool = (name: string): boolean =>
  SUPPORTING_DATABASES_RELEASED || !SUPPORTING_DATABASE_TOOLS.includes(name);

export const SUPPORTING_DATABASE_LIMITS = {
  /** Databases of one gateway. */
  maxDatabases: 10,
  /** Tables with a confirmed column, and confirmed columns, of one database. */
  maxTables: 20,
  maxColumns: 200,
  /** Words of one code column. */
  maxWords: 30,
  /** Approved counts of one database. */
  maxCounts: 20,
  /** Names an agent may ask about in one question. */
  maxNames: 50,
  /** Names of rights beyond the list, given to an admin. */
  maxWideNames: 50,
  /** Tables of one page of the full structure, and columns shown of one table. */
  structurePage: 25,
  maxTableColumns: 1_600,
  /** Characters kept of a rule, a default or a comment in the full structure. */
  maxRuleChars: 1_000,
  /** The whole table is counted up to here; a larger one needs an index on the code column. */
  wholeCountBytes: 100 * 1024 * 1024,
  /** Rows counted per word of a larger table. */
  countCap: 50_000,
  /** The same count within this time is answered from memory. */
  memoryMs: 60_000,
  /** Connections in use, as a share of the limit, from which a question answers `busy`. */
  busyShare: 0.85,
} as const;

/** The rules by which the shape of a column clears it as a code (design.md, "The screener"). */
export const SCREENER_RULES = {
  sampleRows: 5_000,
  minFilled: 200,
  maxDifferent: 30,
  minRowsPerValue: 10,
  maxLength: 24,
  /** Columns tied to one by keys, that are tested with it. More: blocked. */
  maxLinks: 8,
} as const;

// ---------------------------------------------------------------------------------------------
// Names

/**
 * A name of the customer's database: PostgreSQL's 63 bytes, any character but NUL. It is always
 * a bound value matched against the catalog, or quoted by PostgreSQL's own functions.
 */
export const databaseObjectName = z
  .string()
  .min(1)
  .max(63)
  .refine((name) => !name.includes('\0') && new TextEncoder().encode(name).length <= 63, {
    message: 'not a PostgreSQL name',
  });
const typeName = z.string().min(1).max(300);

/** The kind of a column's type: a closed list, so it can be said of any column. */
export const COLUMN_KINDS = [
  'text',
  'whole_number',
  'yes_no',
  'enumeration',
  'time',
  'time_without_zone',
  'date',
  'other',
] as const;
export type ColumnKind = (typeof COLUMN_KINDS)[number];

export const COLUMN_LABELS = ['time', 'safe', 'code', 'identifier', 'free_text', 'none'] as const;
export type ColumnLabel = (typeof COLUMN_LABELS)[number];
/** The labels of a cleared column: only these can be confirmed. */
export const CONFIRMED_LABELS = ['time', 'safe', 'code'] as const;

/** A word of a code column: printable, at most 63 characters (an enumeration's limit). */
export const codeWord = z
  .string()
  .min(1)
  .max(63)
  .regex(/^[^\p{Cc}]+$/u);

export const confirmedColumnSchema = z.strictObject({
  schema: databaseObjectName,
  table: databaseObjectName,
  column: databaseObjectName,
  /** The type as PostgreSQL names it; another type now suspends the label. */
  type: typeName,
  kind: z.enum(COLUMN_KINDS),
  label: z.enum(CONFIRMED_LABELS),
  /** The confirmed words, for a code column that a count uses. */
  words: z.array(codeWord).min(1).max(SUPPORTING_DATABASE_LIMITS.maxWords).optional(),
});
export type ConfirmedColumn = z.infer<typeof confirmedColumnSchema>;

/**
 * How the time zone of a count may be written: `UTC`, or a place such as `America/New_York`.
 * PostgreSQL and a browser mean the same by those, all year. They do not by an offset (`+01` is
 * one hour east here and one hour west there), nor by `CET` and the like (PostgreSQL keeps
 * winter time all summer). A name of this form has no digit and no sign, so a PostgreSQL that
 * does not know it says so and cannot read an offset in it. `Etc/GMT+5` and `EST5EDT` are the
 * same in both, and are left out: people read the first the other way round, and the second is
 * an offset rule where the server has no such file. A place says the same as either.
 * The table of the counts holds this form too (0200).
 */
export const COUNT_TIME_ZONE =
  /^(UTC|(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)(\/[A-Za-z_-]{1,30}){1,2})$/;

/**
 * The one rule for the time zone of a count: the form, and a place that exists. The wire asks
 * for the form alone: a gateway with an older list of places must not refuse a whole config.
 */
export function knownCountTimeZone(zone: string): boolean {
  if (!COUNT_TIME_ZONE.test(zone)) return false;
  try {
    new Intl.DateTimeFormat('en', { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

/** One approved count: a confirmed code (or yes/no) column and at most one time column. */
export const databaseCountSchema = z.strictObject({
  count_id: id,
  schema: databaseObjectName,
  table: databaseObjectName,
  code_column: databaseObjectName,
  time_column: databaseObjectName.optional(),
  /** The time zone of a time column that holds none. */
  time_zone: z.string().regex(COUNT_TIME_ZONE).optional(),
});
export type DatabaseCount = z.infer<typeof databaseCountSchema>;

/**
 * Two random marks the hub gives a database: one for its connection (address, TLS choice, login),
 * one for the set of columns its counts read. Each is replaced, in the same statement, by every
 * change of what it stands for, and none is ever used twice. The signed config carries them, a
 * test and a screen say which ones they ran with, and the hub keeps an answer only when they are
 * the ones it holds now. They are made from nothing, so they tell nobody an address or a name.
 */
export const supportingMarksSchema = z.strictObject({ connection: z.uuid(), columns: z.uuid() });
export type SupportingMarks = z.infer<typeof supportingMarksSchema>;

/** One supporting database, as the signed config carries it. */
export const supportingDatabaseSchema = z.strictObject({
  database_id: id,
  marks: supportingMarksSchema,
  /** The linked engines of this gateway: a read travels on one of them. */
  engine_ids: z.array(id).min(1).max(64),
  system: z.enum(DATABASE_SYSTEMS),
  host: z
    .string()
    .min(1)
    .max(253)
    .regex(/^[A-Za-z0-9.:_-]+$/),
  port: z.number().int().min(1).max(65535),
  database: databaseObjectName,
  tls: databaseTlsSchema,
  /** The login, sealed for this gateway and this database. */
  credentials: z.strictObject({ enc: base64Url.max(1024), ct: base64Url.max(8192) }),
  /** The database's own switch: off refuses every read of an agent. */
  agents_may_ask: z.boolean(),
  columns: z.array(confirmedColumnSchema).max(SUPPORTING_DATABASE_LIMITS.maxColumns),
  counts: z.array(databaseCountSchema).max(SUPPORTING_DATABASE_LIMITS.maxCounts),
});
export type SupportingDatabase = z.infer<typeof supportingDatabaseSchema>;

export interface GrantedColumn {
  schema: string;
  table: string;
  column: string;
}

/** The columns the counts use: what the second script grants, and all the login may read. */
export function grantedColumns(counts: readonly DatabaseCount[]): GrantedColumn[] {
  const found = new Map<string, GrantedColumn>();
  for (const { schema, table, code_column: code, time_column: timeColumn } of counts) {
    for (const column of timeColumn === undefined ? [code] : [code, timeColumn]) {
      found.set(JSON.stringify([schema, table, column]), { schema, table, column });
    }
  }
  return [...found.values()];
}

// ---------------------------------------------------------------------------------------------
// Codes

export const SUPPORTING_DATABASE_ERROR_CODES = [
  // `tls_not_offered` (M40) is the engine's own database's; here it stays `tls_failed`.
  ...DATABASE_ERROR_CODES.filter(
    (code) =>
      code !== 'not_an_engine_database' &&
      code !== 'tls_not_offered' &&
      // M40: of the engine's own database alone, as is the drive question it answers.
      code !== 'not_same_machine',
  ),
  /** The two functions are not there, or differ from the script's. */
  'screener_missing',
  'screener_changed',
  'table_missing',
  /** The table is there, a column of the count is not. */
  'column_missing',
  /**
   * The table is split: divided into parts, or it shares its rows with other tables. This version
   * does not count such tables (design.md, "No split tables").
   */
  'split_table',
  /** The table hides rows by row security: a number could be too low. */
  'row_security',
  /** Part of the table lies on another server. */
  'foreign_part',
  /** A larger table without an index that starts with the code column. */
  'needs_index',
  /**
   * The column's type changed since it was confirmed, or it takes different words as equal now, or
   * the confirmed words are not the labels of its enumeration any more.
   */
  'label_suspended',
  /**
   * PostgreSQL refuses a statement of the count though the login has every right of the second
   * script: a right no script gives, or a time zone this server does not know.
   */
  'count_refused',
  /** The count names a column that is not confirmed for it. */
  'not_confirmed',
] as const;
export type SupportingDatabaseErrorCode =
  | Exclude<
      (typeof DATABASE_ERROR_CODES)[number],
      'not_an_engine_database' | 'tls_not_offered' | 'not_same_machine'
    >
  | 'screener_missing'
  | 'screener_changed'
  | 'table_missing'
  | 'column_missing'
  | 'split_table'
  | 'row_security'
  | 'foreign_part'
  | 'needs_index'
  | 'label_suspended'
  | 'count_refused'
  | 'not_confirmed';

/**
 * What stops a running count, as a test finds it in the catalog and by having PostgreSQL plan the
 * count's own statements: the codes the count itself would end with. In the order a test names them
 * when the counts differ: first what the second script cannot help with (it stops at a table or
 * column that is gone), then the missing right, then the index, and last a table that is locked
 * now, which only time helps. `ready`: every statement of every count was planned, also when there
 * is no count.
 */
export const COUNT_STOPS = [
  'not_confirmed',
  'table_missing',
  'column_missing',
  'split_table',
  'foreign_part',
  'row_security',
  'label_suspended',
  'count_refused',
  'not_granted',
  'needs_index',
  'lock_timeout',
] as const satisfies readonly SupportingDatabaseErrorCode[];
export const COUNTS_FOUND = ['ready', ...COUNT_STOPS] as const;
export type CountsFound = (typeof COUNTS_FOUND)[number];

/** What the login can do beyond the list. Kinds; the names are for an admin alone. */
export const SUPPORTING_LOGIN_WIDE_KINDS = [
  'superuser',
  'create_database',
  'create_role',
  'replication',
  'bypass_row_security',
  'role_membership',
  'owns_objects',
  'default_privileges',
  'schema_create',
  'write_right',
  'other_table',
  'other_column',
  /** A right on a function given to the login itself, beyond the two of the script. */
  'function_right',
  'large_object',
  'system_table',
] as const;
export type SupportingLoginWideKind = (typeof SUPPORTING_LOGIN_WIDE_KINDS)[number];

/** Why a column was cleared or blocked. */
export const SCREEN_REASONS = [
  // Cleared by:
  'enumeration',
  'check_rule',
  'shape',
  'yes_no',
  'database_time',
  // Blocked by:
  'listed_name',
  'listed_comment',
  'key_link',
  'channel',
  'five_digits',
  'looks_like_date',
  'looks_like_ssn',
  'looks_like_phone',
  'looks_like_address',
  'common_name',
  'more_than_one_word',
  'too_long',
  'too_few_values',
  'too_many_values',
  'rare_value',
  'date_only',
  'time_without_default',
  /** Its type is not tested, or the database computes it from other columns. */
  'type_not_tested',
  /**
   * The table is split: divided, a part of one, or tied to another table by inheritance. Its keys
   * and comments can stand on another table, so no column of it is cleared.
   */
  'split_table',
  'not_granted',
  'row_security',
  'foreign_part',
  'not_readable',
  'not_reached',
  /**
   * The function inside the database gives no word, or another one than the rule lists. Also a
   * rule with a word that ends in a blank: the function gives no word of such a column.
   */
  'function_refused',
  /**
   * A check rule names this text column and is not one Fivo reads in full: another form, several
   * columns, not validated, not shared with the tables below, or on a table below. It blocks.
   */
  'rule_not_read',
  /** The column's collation takes words that differ as equal (`NEW` and `new`). It blocks. */
  'folds_words',
  'second_look',
] as const;
export type ScreenReason = (typeof SCREEN_REASONS)[number];

export const SECOND_LOOK_STATES = [
  /** No code column needed it. */
  'not_needed',
  'done',
  'not_available',
  'failed',
] as const;
export type SecondLookState = (typeof SECOND_LOOK_STATES)[number];

// ---------------------------------------------------------------------------------------------
// The four reads

export const DATABASE_TEST_READ = 'read.database_test' as const;
export const DATABASE_STRUCTURE_READ = 'read.database_structure' as const;
export const DATABASE_SCREEN_READ = 'read.database_screen' as const;
export const DATABASE_COUNT_READ = 'read.database_count' as const;
export const SUPPORTING_DATABASE_COMMANDS = [
  DATABASE_TEST_READ,
  DATABASE_STRUCTURE_READ,
  DATABASE_SCREEN_READ,
  DATABASE_COUNT_READ,
] as const;
export type SupportingDatabaseCommand = (typeof SUPPORTING_DATABASE_COMMANDS)[number];

/**
 * Set by the hub, and only for a person who is an admin at organization or operator level. The
 * gateway believes it only when the signed command names no issuer (a person).
 */
const admin = z.literal(true).optional();
const tableName = z.strictObject({ schema: databaseObjectName, table: databaseObjectName });

export const databaseTestArgsSchema = z.strictObject({ database_id: id, admin });
export const databaseStructureArgsSchema = z.discriminatedUnion('view', [
  /** An admin: every table with its columns, types and rules, in pages. */
  z.strictObject({
    database_id: id,
    admin,
    view: z.literal('full'),
    after: tableName.optional(),
  }),
  /** The confirmed columns and whether they are still there. */
  z.strictObject({ database_id: id, admin, view: z.literal('confirmed') }),
  /** Names the caller already has: there, missing or of another type. */
  z.strictObject({
    database_id: id,
    admin,
    view: z.literal('names'),
    names: z
      .array(
        z.strictObject({
          /** `public` when absent. */
          schema: databaseObjectName.optional(),
          table: databaseObjectName,
          column: databaseObjectName.optional(),
          type: typeName.optional(),
        }),
      )
      .min(1)
      .max(SUPPORTING_DATABASE_LIMITS.maxNames),
  }),
]);
export const databaseScreenArgsSchema = z.strictObject({
  database_id: id,
  admin,
  ...tableName.shape,
  /** Columns a channel's connector settings write an HL7 patient field into: blocked. */
  patient_columns: z
    .array(databaseObjectName)
    .max(SUPPORTING_DATABASE_LIMITS.maxTableColumns)
    .optional(),
});
export const databaseCountArgsSchema = z.strictObject({ database_id: id, count_id: id, admin });

/** What every answer starts with. */
const head = {
  database_id: id,
  at: time,
  /**
   * `login_too_wide`: the login can do more than the list; nothing was asked. `failed`: no
   * answer, `code` says why.
   */
  outcome: z.enum(['ok', 'login_too_wide', 'failed']),
  code: z.enum(SUPPORTING_DATABASE_ERROR_CODES).optional(),
  sqlstate: sqlState.optional(),
  too_wide: z
    .array(z.enum(SUPPORTING_LOGIN_WIDE_KINDS))
    .max(SUPPORTING_LOGIN_WIDE_KINDS.length)
    .optional(),
  /** What the login can read beyond the list, by name: for an admin, never for an agent. */
  wide_names: z
    .array(
      z.strictObject({
        schema: databaseObjectName,
        table: databaseObjectName,
        column: databaseObjectName.nullable(),
      }),
    )
    .max(SUPPORTING_DATABASE_LIMITS.maxWideNames)
    .optional(),
};

const testAnswer = {
  ...head,
  took_ms: count.optional(),
  server_version_num: count.optional(),
  /** The server is a copy that follows another one. */
  from_copy: z.boolean().optional(),
  screener: z.enum(['ready', 'changed', 'missing']).optional(),
  /** Whether the running counts could run: what the login may read, and what is there. */
  counts: z.enum(COUNTS_FOUND).optional(),
  /** Functions with their owner's rights that `PUBLIC` may call: a fact, not a refusal. */
  public_definer_functions: count.optional(),
};
/** A test that passed says both what it found of the screener and of the counts. */
const saysAll = (test: { outcome: string; screener?: unknown; counts?: unknown }): boolean =>
  test.outcome !== 'ok' || (test.screener !== undefined && test.counts !== undefined);

/**
 * The marks an answer was made with, for the hub alone: an admin's test and screen carry them,
 * the hub compares them, and no answer to a person or an agent has them.
 */
const tested = supportingMarksSchema.optional();
export const databaseTestResultSchema = z.strictObject({ ...testAnswer, tested }).refine(saysAll);
export type DatabaseTestResult = z.infer<typeof databaseTestResultSchema>;
/** The same without the marks: what the person who asked is answered. */
export const databaseTestShownSchema = z.strictObject(testAnswer).refine(saysAll);

export const NAME_STATES = ['there', 'missing', 'other_type'] as const;
export type NameState = (typeof NAME_STATES)[number];
const ruleText = z.string().max(SUPPORTING_DATABASE_LIMITS.maxRuleChars);

export const databaseStructureResultSchema = z.strictObject({
  ...head,
  confirmed: z
    .array(
      z.strictObject({
        schema: databaseObjectName,
        table: databaseObjectName,
        column: databaseObjectName,
        kind: z.enum(COLUMN_KINDS),
        label: z.enum(CONFIRMED_LABELS),
        state: z.enum(NAME_STATES),
      }),
    )
    .max(SUPPORTING_DATABASE_LIMITS.maxColumns)
    .optional(),
  /** Columns of the database that hold no confirmed label: a number, never their names. */
  unlabelled_columns: count.optional(),
  /** By the position of the names asked about; the names are not repeated. */
  names: z.array(z.enum(NAME_STATES)).max(SUPPORTING_DATABASE_LIMITS.maxNames).optional(),
  /** For an admin only. */
  tables: z
    .array(
      z.strictObject({
        schema: databaseObjectName,
        table: databaseObjectName,
        what: z.enum(['table', 'divided_table', 'view', 'foreign_table']),
        row_security: z.boolean(),
        /** The table's check rules and keys, as PostgreSQL writes them. */
        rules: z.array(ruleText).max(100),
        columns: z
          .array(
            z.strictObject({
              column: databaseObjectName,
              type: typeName,
              kind: z.enum(COLUMN_KINDS),
              may_be_empty: z.boolean(),
              default: ruleText.nullable(),
              comment: ruleText.nullable(),
            }),
          )
          .max(SUPPORTING_DATABASE_LIMITS.maxTableColumns),
      }),
    )
    .max(SUPPORTING_DATABASE_LIMITS.structurePage)
    .optional(),
  /** Ask again with `after` for the next page; null at the end. */
  next: tableName.nullable().optional(),
});
export type DatabaseStructureResult = z.infer<typeof databaseStructureResultSchema>;

/**
 * What the screener counted in at most 5,000 rows. Numbers about the values, never a value.
 * With fewer than ten filled values everything but the two first is null: a count over one row
 * would describe one person.
 */
export const columnFactsSchema = z.strictObject({
  rows_seen: count,
  filled: count,
  different: count.nullable(),
  /** Rows that share the rarest value. */
  rarest: count.nullable(),
  /** The length of the longest value; 25 stands for anything above 24. */
  longest: count.max(25).nullable(),
  digits: count.nullable(),
  dates: count.nullable(),
  ssns: count.nullable(),
  phones: count.nullable(),
  addresses: count.nullable(),
  names: count.nullable(),
  several_words: count.nullable(),
});
export type ColumnFacts = z.infer<typeof columnFactsSchema>;

export const screenedColumnSchema = z.strictObject({
  column: databaseObjectName,
  type: typeName,
  kind: z.enum(COLUMN_KINDS),
  cleared: z.boolean(),
  label: z.enum(COLUMN_LABELS),
  reasons: z.array(z.enum(SCREEN_REASONS)).min(1).max(SCREEN_REASONS.length),
  facts: columnFactsSchema.optional(),
  /**
   * The words of a code column that passed the rules inside the database. Also there when only
   * the second look blocked it: an admin sees them and may clear the column.
   */
  words: z.array(codeWord).max(SUPPORTING_DATABASE_LIMITS.maxWords).optional(),
});
export type ScreenedColumn = z.infer<typeof screenedColumnSchema>;

export const databaseScreenResultSchema = z.strictObject({
  ...head,
  tested,
  second_look: z.enum(SECOND_LOOK_STATES).optional(),
  columns: z.array(screenedColumnSchema).max(SUPPORTING_DATABASE_LIMITS.maxTableColumns).optional(),
});
export type DatabaseScreenResult = z.infer<typeof databaseScreenResultSchema>;

/** The age of the oldest row of a group, rounded; above 90 days only that it is above. */
export const rowAgeSchema = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('minutes'), value: count.max(119) }),
  z.strictObject({ state: z.literal('hours'), value: count.max(47) }),
  z.strictObject({ state: z.literal('days'), value: count.max(90) }),
  z.strictObject({ state: z.literal('over_90_days') }),
  /** The oldest time lies in the future, is not a time, or its zone is not known. */
  z.strictObject({ state: z.literal('not_trusted') }),
  /** No row of the group holds a time. */
  z.strictObject({ state: z.literal('no_time') }),
]);
export type RowAge = z.infer<typeof rowAgeSchema>;

const group = z.strictObject({
  count,
  /** The count stopped at the limit of a larger table: there are at least this many. */
  capped: z.boolean(),
  /** Absent when the count has no time column, and for a larger table. */
  oldest: rowAgeSchema.optional(),
});
export type CountGroup = z.infer<typeof group>;

export const databaseCountResultSchema = z.strictObject({
  ...head,
  count_id: id,
  from_copy: z.boolean().optional(),
  /** Seconds since the numbers were read, when they come from the gateway's memory. */
  memory_age_s: count.max(60).optional(),
  /** By position in the confirmed word list; a yes/no column has `true` and then `false`. */
  words: z.array(group).max(SUPPORTING_DATABASE_LIMITS.maxWords).optional(),
  /** Any other value. Null for a larger table: it is not counted, and said so. */
  other: group.nullable().optional(),
  empty: group.optional(),
});
export type DatabaseCountResult = z.infer<typeof databaseCountResultSchema>;

/** Every open string of the four answers with its kind in the agent data filter. */
export const SUPPORTING_DATABASE_INVENTORY: Readonly<
  Record<SupportingDatabaseCommand, Readonly<Record<string, readonly string[]>>>
> = (() => {
  const fixed = ['database_id', 'sqlstate'];
  const wide = ['wide_names[].schema', 'wide_names[].table', 'wide_names[].column'];
  const marks = ['tested.connection', 'tested.columns'];
  return {
    [DATABASE_TEST_READ]: { fixed, opaque: [...wide, ...marks] },
    [DATABASE_STRUCTURE_READ]: {
      fixed,
      // Names an admin confirmed: Rob's decision 1 of 2026-12-28 lets an agent see them.
      name: ['confirmed[].schema', 'confirmed[].table', 'confirmed[].column'],
      opaque: [
        ...wide,
        'tables[].schema',
        'tables[].table',
        'tables[].rules[]',
        'tables[].columns[].column',
        'tables[].columns[].type',
        'tables[].columns[].default',
        'tables[].columns[].comment',
        'next.schema',
        'next.table',
      ],
    },
    [DATABASE_SCREEN_READ]: {
      fixed,
      opaque: [...wide, ...marks, 'columns[].column', 'columns[].type', 'columns[].words[]'],
    },
    [DATABASE_COUNT_READ]: { fixed: [...fixed, 'count_id'], opaque: wide },
  };
})();

// ---------------------------------------------------------------------------------------------
// The sealed login

/** The login of a supporting database. The address travels inside the sealed text. */
export interface SupportingDatabaseLogin {
  user: string;
  password: string;
  host: string;
  port: number;
  database: string;
}

const LOGIN_KIND = 'supporting_database';

/**
 * Seals the login to the gateway's key, bound to the organization, the gateway and the
 * database. Its purpose and its inner kind are its own: an engine's login, the login of an
 * engine's own database and this one never open as each other.
 */
export function sealSupportingDatabaseLogin(
  recipientPublicKey: Uint8Array,
  binding: SupportingLoginBinding,
  login: SupportingDatabaseLogin,
): Promise<Sealed> {
  const text = JSON.stringify({
    kind: LOGIN_KIND,
    db_user: login.user,
    db_password: login.password,
    db_host: login.host,
    db_port: login.port,
    db_name: login.database,
  });
  return sealSupportingLogin(recipientPublicKey, binding, new TextEncoder().encode(text));
}

const loginSchema = z.strictObject({
  kind: z.literal(LOGIN_KIND),
  db_user: z.string(),
  db_password: z.string(),
  db_host: z.string(),
  db_port: z.number(),
  db_name: z.string(),
});

/** Opens a sealed login. Throws SealError; its message never holds a value. */
export async function openSupportingDatabaseLogin(
  recipientPrivateKey: Uint8Array,
  binding: SupportingLoginBinding,
  sealed: Sealed,
): Promise<SupportingDatabaseLogin> {
  const text = new TextDecoder().decode(
    await openSupportingLogin(recipientPrivateKey, binding, sealed),
  );
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    value = undefined;
  }
  const parsed = loginSchema.safeParse(value);
  if (!parsed.success) {
    throw new SealError('the sealed blob does not hold the login of a supporting database');
  }
  const { db_user: user, db_password: password, db_host: host, db_port: port } = parsed.data;
  return { user, password, host, port, database: parsed.data.db_name };
}
