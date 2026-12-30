/**
 * M30 L6 part C (openspec/changes/m30-supporting-databases): what Fivo answers about the
 * databases beside an engine, to people (the routes under /orgs/:orgId/supporting-databases)
 * and to agents (fivo_list_supporting_databases and the two live tools).
 *
 * The login is in no schema of this file but the sealed one of a request. The address is in the
 * people's answers only. An agent gets names an admin confirmed, numbers, ids and fixed words.
 */
import { z } from 'zod';
import { DATABASE_SYSTEMS, databaseTlsSchema } from './engine-database';
import { DATABASE_LOGIN_PROBLEMS } from './engine-database-api';
import {
  COLUMN_KINDS,
  COLUMN_LABELS,
  CONFIRMED_LABELS,
  SCREEN_REASONS,
  SECOND_LOOK_STATES,
  SUPPORTING_DATABASE_ERROR_CODES,
  SUPPORTING_DATABASE_LIMITS,
  SUPPORTING_LOGIN_WIDE_KINDS,
  codeWord,
  columnFactsSchema,
  databaseCountResultSchema,
  databaseObjectName,
  databaseStructureResultSchema,
  COUNTS_FOUND,
  databaseTestShownSchema,
} from './supporting-databases';

const Uuid = z.uuid();
const IsoTime = z.iso.datetime();
const count = z.number().int().nonnegative();
const L = SUPPORTING_DATABASE_LIMITS;

export const SUPPORTING_DATABASE_API_LIMITS = {
  /** Linked engines of one database: what the config's schema takes. */
  maxEngines: 64,
  /** Other names of one server. */
  maxAddresses: 10,
  /** Tables whose screen is kept while none of their columns is confirmed; the oldest goes. */
  maxOpenTables: 40,
  /**
   * One database's part of the signed config, as JSON. A change that would make it larger is
   * refused, so the `databases` of one gateway never pass ten times this.
   */
  maxConfigBytes: 128 * 1024,
  /** Channels named in one answer of "which channels use it"; the numbers are always whole. */
  maxChannels: 200,
} as const;

const Host = z
  .string()
  .min(1)
  .max(253)
  .regex(/^[A-Za-z0-9.:_-]+$/);
const Port = z.number().int().min(1).max(65535);
export const supportingDatabaseName = z
  .string()
  .min(1)
  .max(80)
  .regex(/^[^\p{Cc}]+$/u)
  .refine((name) => name.trim() === name, { message: 'no space at the ends' });
const SealedLogin = z.strictObject({
  enc: z
    .string()
    .regex(/^[A-Za-z0-9_-]+$/)
    .max(1024),
  ct: z
    .string()
    .regex(/^[A-Za-z0-9_-]+$/)
    .max(8192),
});

// ---------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------

export const SupportingDatabaseParamsSchema = z.strictObject({ orgId: Uuid, databaseId: Uuid });
export const SupportingDatabaseEngineParamsSchema = SupportingDatabaseParamsSchema.extend({
  engineId: Uuid,
});
export const SupportingDatabaseCountParamsSchema = SupportingDatabaseParamsSchema.extend({
  countId: Uuid,
});

const connection = {
  name: supportingDatabaseName,
  system: z.enum(DATABASE_SYSTEMS),
  host: Host,
  port: Port,
  database: databaseObjectName,
  tls: databaseTlsSchema,
};
/**
 * POST /orgs/:orgId/supporting-databases. The browser chooses `databaseId`: the login is sealed
 * for the organization, the gateway and that id (sealSupportingDatabaseLogin).
 */
export const AddSupportingDatabaseRequestSchema = z.strictObject({
  databaseId: Uuid,
  engineId: Uuid,
  ...connection,
  login: SealedLogin,
});
export type AddSupportingDatabaseRequest = z.infer<typeof AddSupportingDatabaseRequestSchema>;
/** PUT .../:databaseId. Another address needs a new login: it is sealed inside it. */
export const ChangeSupportingDatabaseRequestSchema = z.strictObject({
  ...connection,
  /** Leave the stored CA certificate as it is: the form does not get it back. */
  keepCa: z.boolean().optional(),
  login: SealedLogin.optional(),
});
export type ChangeSupportingDatabaseRequest = z.infer<typeof ChangeSupportingDatabaseRequestSchema>;
/** PATCH .../:databaseId/switches. */
export const SwitchSupportingDatabaseRequestSchema = z
  .strictObject({ enabled: z.boolean().optional(), agentsMayAsk: z.boolean().optional() })
  .refine((body) => body.enabled !== undefined || body.agentsMayAsk !== undefined);
export type SwitchSupportingDatabaseRequest = z.infer<typeof SwitchSupportingDatabaseRequestSchema>;
/** PUT .../:databaseId/addresses: the whole list. */
export const SupportingDatabaseAddressesRequestSchema = z.strictObject({
  addresses: z
    .array(z.strictObject({ host: Host, port: Port }))
    .max(SUPPORTING_DATABASE_API_LIMITS.maxAddresses),
});

const tableName = { schema: databaseObjectName, table: databaseObjectName };
/** POST .../:databaseId/structure: a page of everything (an admin), or the confirmed columns. */
export const SupportingDatabaseStructureRequestSchema = z.discriminatedUnion('view', [
  z.strictObject({ view: z.literal('full'), after: z.strictObject(tableName).optional() }),
  z.strictObject({ view: z.literal('confirmed') }),
]);
export type SupportingDatabaseStructureRequest = z.infer<
  typeof SupportingDatabaseStructureRequestSchema
>;
/** POST .../:databaseId/screen. */
export const ScreenSupportingTableRequestSchema = z.strictObject(tableName);
/**
 * POST .../:databaseId/confirm: the decision about one screened table, by the id of the stored
 * screen. `columns` is the whole list of the table's confirmed columns after it; `clear` names
 * those of them that only the second look blocked and that the person clears. Names only: a
 * label, a word or a reason is no part of the request.
 */
export const ConfirmSupportingColumnsRequestSchema = z
  .strictObject({
    screenId: Uuid,
    ...tableName,
    columns: z.array(databaseObjectName).max(L.maxColumns),
    clear: z.array(databaseObjectName).max(L.maxColumns).default([]),
  })
  .refine(
    (body) =>
      new Set(body.columns).size === body.columns.length &&
      body.clear.every((name) => body.columns.includes(name)),
    { message: 'a column twice, or one to clear that is not confirmed' },
  );
export type ConfirmSupportingColumnsRequest = z.infer<typeof ConfirmSupportingColumnsRequestSchema>;
/** POST .../:databaseId/counts. */
export const AddSupportingCountRequestSchema = z.strictObject({
  ...tableName,
  codeColumn: databaseObjectName,
  timeColumn: databaseObjectName.optional(),
  /** Any short text: the hub answers `time_zone` for one it does not take (knownCountTimeZone). */
  timeZone: z.string().max(64).optional(),
});
export type AddSupportingCountRequest = z.infer<typeof AddSupportingCountRequestSchema>;

// ---------------------------------------------------------------------------------------
// Answers to people
// ---------------------------------------------------------------------------------------

/** How a database is doing, in one word. Worked out when it is read, never stored. */
export const SUPPORTING_DATABASE_UI_STATES = [
  'switched_off',
  'not_supported',
  'gateway_too_old',
  'login_unusable',
  'not_tested',
  'login_too_wide',
  'not_reachable',
  'screener_missing',
  'screener_changed',
  'second_script_due',
  'count_stopped',
  'working',
] as const;
export type SupportingDatabaseUiState = (typeof SUPPORTING_DATABASE_UI_STATES)[number];

/** The next step of a state, in Fivo's own fixed words. They name nothing of the customer. */
export const SUPPORTING_DATABASE_STATE_WORDS: Record<
  SupportingDatabaseUiState,
  { title: string; nextStep: string }
> = {
  switched_off: {
    title: 'Switched off',
    nextStep: 'An admin switches the database on again on the engine’s Database tab.',
  },
  not_supported: { title: 'Not supported', nextStep: 'Fivo reads only PostgreSQL.' },
  gateway_too_old: {
    title: 'Gateway too old',
    nextStep: 'The engine’s gateway needs an update; an admin updates it on the Gateways page.',
  },
  login_unusable: {
    title: 'Login must be entered again',
    nextStep:
      'The stored login was sealed for an older gateway key and cannot be opened. An admin enters it again.',
  },
  not_tested: {
    title: 'Not tested',
    nextStep: 'An admin tests the connection on the engine’s Database tab.',
  },
  login_too_wide: {
    title: 'The login can read too much',
    nextStep:
      'The gateway refused the login and read nothing. The database administrator runs both scripts again; they take back every right beyond the list.',
  },
  not_reachable: {
    title: 'Not reachable',
    nextStep:
      'The newest test did not get through. An admin checks the address, the certificate choice and the login, and tests again.',
  },
  screener_missing: {
    title: 'First script not run',
    nextStep: 'The database administrator runs the first script; then an admin tests again.',
  },
  screener_changed: {
    title: 'The screener was changed',
    nextStep:
      'Its functions differ from the script’s. The database administrator runs the first script again, and then the second.',
  },
  second_script_due: {
    title: 'Second script due',
    nextStep:
      'The login cannot read every column that is counted, or what is counted changed after the newest test. The database administrator runs the second script (Counts tab); then an admin tests again. Until then the gateway may refuse every question.',
  },
  count_stopped: {
    title: 'A count cannot run',
    nextStep:
      'The newest test (Connect tab) says why: a counted table or column is gone or changed, is split into parts, hides rows, needs an index or was locked, or the database refuses the count itself. The second script does not help. An admin does what the test says, or removes the count (Counts tab), and tests again.',
  },
  working: { title: 'Working', nextStep: 'Nothing to do.' },
};

export const SupportingDatabaseSummarySchema = z.strictObject({
  databaseId: Uuid,
  gatewayId: Uuid,
  name: z.string(),
  state: z.enum(SUPPORTING_DATABASE_UI_STATES),
  system: z.enum(DATABASE_SYSTEMS),
  host: z.string(),
  port: z.number().int(),
  database: z.string(),
  enabled: z.boolean(),
  agentsMayAsk: z.boolean(),
  /** The linked engines the reader may read. */
  engineIds: z.array(Uuid),
  confirmedColumns: count,
  /** Every count for an admin; for any other reader only those whose columns are confirmed. */
  counts: count,
  /**
   * Counts that wait because a column is not confirmed, for an admin. Null for any other reader:
   * the database gives them none, so a list without a count does not mean that there is none.
   */
  countsNotConfirmed: count.nullable(),
  test: z
    .strictObject({
      at: IsoTime,
      outcome: z.enum(['ok', 'login_too_wide', 'failed']),
      code: z.enum(SUPPORTING_DATABASE_ERROR_CODES).nullable(),
      tooWide: z.array(z.enum(SUPPORTING_LOGIN_WIDE_KINDS)),
      serverVersionNum: count.nullable(),
      fromCopy: z.boolean().nullable(),
      screener: z.enum(['ready', 'changed', 'missing']).nullable(),
      /** Whether the running counts could run; null when the test did not get that far. */
      counts: z.enum(COUNTS_FOUND).nullable(),
      /** The test is of another connection than the one that is set now. */
      outdated: z.boolean(),
      /** The counts read other columns than at this test. */
      countsChanged: z.boolean(),
    })
    .nullable(),
});
export type SupportingDatabaseSummary = z.infer<typeof SupportingDatabaseSummarySchema>;

const Sealing = z.strictObject({
  gatewayId: Uuid,
  publicKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});
/** GET /orgs/:orgId/supporting-databases. */
export const SupportingDatabasesResponseSchema = z.strictObject({
  serverTime: IsoTime,
  canManage: z.boolean(),
  databases: z.array(SupportingDatabaseSummarySchema),
});
export type SupportingDatabasesResponse = z.infer<typeof SupportingDatabasesResponseSchema>;
/** GET /orgs/:orgId/engines/:engineId/supporting-databases. */
export const EngineSupportingDatabasesResponseSchema = SupportingDatabasesResponseSchema.extend({
  engineId: Uuid,
  /** Null: the gateway has reported no version. */
  gatewaySupports: z.boolean().nullable(),
  /** What the browser seals a login to. Only for a person who may manage. */
  sealing: Sealing.nullable(),
  /** Databases of the same gateway that are not linked to this engine; for an admin. */
  linkable: z.array(z.strictObject({ databaseId: Uuid, name: z.string() })),
});
export type EngineSupportingDatabasesResponse = z.infer<
  typeof EngineSupportingDatabasesResponseSchema
>;

/** What a person decided or can decide about a column. */
export const SUPPORTING_COLUMN_STATES = [
  'confirmed',
  /** The screen cleared it: it can be confirmed. */
  'cleared',
  /** Only the second look blocked it and its words are kept: an admin may clear it by name. */
  'second_look_only',
  'blocked',
] as const;
export const SupportingColumnSchema = z.strictObject({
  column: z.string(),
  type: z.string(),
  kind: z.enum(COLUMN_KINDS),
  label: z.enum(COLUMN_LABELS),
  state: z.enum(SUPPORTING_COLUMN_STATES),
  reasons: z.array(z.enum(SCREEN_REASONS)),
  facts: columnFactsSchema.nullable(),
  /** The second look at this column; `not_needed` when its rule or type skips it. */
  secondLook: z.enum(SECOND_LOOK_STATES),
  words: z.array(codeWord).nullable(),
  clearedByPerson: z.boolean(),
  confirmedAt: IsoTime.nullable(),
});
export type SupportingColumn = z.infer<typeof SupportingColumnSchema>;
export const SupportingTableSchema = z.strictObject({
  schema: z.string(),
  table: z.string(),
  screenId: Uuid,
  screenedAt: IsoTime,
  /** For the table: `failed` or `not_available` when a column missed its second look. */
  secondLook: z.enum(SECOND_LOOK_STATES),
  /** Blocked columns, for an admin. Null for any other reader: the database gives them none. */
  blocked: count.nullable(),
  columns: z.array(SupportingColumnSchema),
});
export type SupportingTable = z.infer<typeof SupportingTableSchema>;
export const SupportingCountSchema = z.strictObject({
  countId: Uuid,
  schema: z.string(),
  table: z.string(),
  codeColumn: z.string(),
  timeColumn: z.string().nullable(),
  timeZone: z.string().nullable(),
  /** `not_confirmed`: a column of it is no longer confirmed, and it does not run. */
  state: z.enum(['ready', 'not_confirmed']),
  /** What the positions of an answer stand for; `true` and `false` for a yes/no column. */
  words: z.array(z.string()),
});
export type SupportingCount = z.infer<typeof SupportingCountSchema>;
/** GET /orgs/:orgId/supporting-databases/:databaseId. */
export const SupportingDatabaseResponseSchema = SupportingDatabaseSummarySchema.extend({
  serverTime: IsoTime,
  canManage: z.boolean(),
  tlsMode: z.enum(['verify', 'pin', 'loopback_clear']),
  tlsFingerprint: z.string().nullable(),
  hasCa: z.boolean(),
  setAt: IsoTime,
  loginProblem: z.enum(DATABASE_LOGIN_PROBLEMS).nullable(),
  sealing: Sealing.nullable(),
  addresses: z.array(z.strictObject({ host: z.string(), port: z.number().int() })),
  tables: z.array(SupportingTableSchema),
  /** The counts the reader may see: see `countsNotConfirmed`. */
  countList: z.array(SupportingCountSchema),
});
export type SupportingDatabaseResponse = z.infer<typeof SupportingDatabaseResponseSchema>;

/** A live answer, or `pending`: the gateway did not answer in time and nothing was kept. */
const live = <T extends z.ZodType>(result: T) =>
  z.discriminatedUnion('status', [
    z.strictObject({ status: z.literal('done'), engineId: Uuid, commandId: Uuid, result }),
    z.strictObject({ status: z.literal('pending'), engineId: Uuid, commandId: Uuid }),
  ]);
export const SupportingTestResponseSchema = live(databaseTestShownSchema);
export type SupportingTestResponse = z.infer<typeof SupportingTestResponseSchema>;
export const SupportingStructureResponseSchema = live(databaseStructureResultSchema);
export type SupportingStructureResponse = z.infer<typeof SupportingStructureResponseSchema>;
export const SupportingCountResponseSchema = live(
  z.strictObject({ counted: SupportingCountSchema, answer: databaseCountResultSchema }),
);
export type SupportingCountResponse = z.infer<typeof SupportingCountResponseSchema>;
/** A screen that ended `ok` answers the stored table; anything else its fixed code. */
export const SupportingScreenResponseSchema = live(
  z.strictObject({
    outcome: z.enum(['ok', 'login_too_wide', 'failed']),
    code: z.enum(SUPPORTING_DATABASE_ERROR_CODES).nullable(),
    /** Rights beyond the list, by name, for the admin who asked. Not stored. */
    wideNames: z.array(
      z.strictObject({ schema: z.string(), table: z.string(), column: z.string().nullable() }),
    ),
    table: SupportingTableSchema.nullable(),
    /** Columns whose confirmation ended, because the screen says something else now. */
    confirmationsEnded: count,
  }),
);
export type SupportingScreenResponse = z.infer<typeof SupportingScreenResponseSchema>;

// ---------------------------------------------------------------------------------------
// Which channels use it
// ---------------------------------------------------------------------------------------

/** Every answer carries it. It never says that no channel uses the database. */
export const SUPPORTING_CHANNELS_NOTE =
  'From the address in the settings of each channel’s database connectors, as last synced. ' +
  'A channel that reaches the database under another database name is not found. ' +
  'Fivo does not read scripts: a channel with a script may use the database without being ' +
  'listed here. The number counts the channels with a script step or a JavaScript connector. ' +
  'Not in it, because Fivo does not know them: a channel’s own deploy, undeploy, preprocessor ' +
  'and postprocessor scripts, and a database connector that runs a script of its own.';
const UsingChannel = z.strictObject({ channelRowId: Uuid, name: z.string() });
export const SupportingChannelsSchema = z.strictObject({
  engines: z.array(
    z.strictObject({
      engineId: Uuid,
      /** Null: this engine's channels were never synced, so nothing can be said. */
      asOf: IsoTime.nullable(),
      channels: count,
      uses: z.array(UsingChannel).max(SUPPORTING_DATABASE_API_LIMITS.maxChannels),
      usesCount: count,
      /** A variable in the address, or an address that cannot be read for sure. */
      cannotTell: z.array(UsingChannel).max(SUPPORTING_DATABASE_API_LIMITS.maxChannels),
      cannotTellCount: count,
      /** Channels with a script Fivo does not read, whether listed above or not. */
      scriptsNotRead: count,
    }),
  ),
  note: z.literal(SUPPORTING_CHANNELS_NOTE),
});
export type SupportingChannels = z.infer<typeof SupportingChannelsSchema>;

// ---------------------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------------------

/** One row per change. Parameters are ids, flags, fixed codes and numbers; no name or address. */
export const SUPPORTING_DATABASE_AUDIT_ACTIONS = {
  added: 'supporting_database.added',
  changed: 'supporting_database.changed',
  switched: 'supporting_database.switched',
  linked: 'supporting_database.linked',
  unlinked: 'supporting_database.unlinked',
  addressesSet: 'supporting_database.addresses_set',
  screened: 'supporting_database.screened',
  confirmed: 'supporting_database.columns_confirmed',
  /** The same, when a person cleared at least one column that the second look blocked. */
  confirmedCleared: 'supporting_database.columns_confirmed.person_cleared_second_look',
  countAdded: 'supporting_database.count_added',
  countRemoved: 'supporting_database.count_removed',
  removed: 'supporting_database.removed',
} as const;

// ---------------------------------------------------------------------------------------
// fivo_list_supporting_databases
// ---------------------------------------------------------------------------------------

export const SupportingDatabasesToolInputShape = {
  organizationId: Uuid.optional(),
  engineId: Uuid,
};
/** A confirmed name after the agent data filter: a part it hides is replaced by a longer mark. */
const ToolName = z.string().min(1).max(500);
const ToolCount = z.strictObject({
  countId: Uuid,
  schema: ToolName,
  table: ToolName,
  codeColumn: ToolName,
  timeColumn: ToolName.nullable(),
  words: z.array(ToolName).max(L.maxWords),
});
/** What an agent reads: no address, no login, no name an admin did not confirm. */
export const SupportingDatabasesToolOutputSchema = z.strictObject({
  engineId: Uuid,
  asOf: IsoTime,
  databases: z
    .array(
      z.strictObject({
        databaseId: Uuid,
        /** The name an admin gave it in Fivo. */
        name: ToolName,
        system: z.enum(DATABASE_SYSTEMS),
        state: z.enum(SUPPORTING_DATABASE_UI_STATES),
        nextStep: z.string().max(400),
        /** Off: every question of an agent is refused, and no confirmed name is here. */
        agentsMayAsk: z.boolean(),
        testedAt: IsoTime.nullable(),
        confirmedColumns: z
          .array(
            z.strictObject({
              schema: ToolName,
              table: ToolName,
              column: ToolName,
              kind: z.enum(COLUMN_KINDS),
              label: z.enum(CONFIRMED_LABELS),
            }),
          )
          .max(L.maxColumns),
        /** The counts that run. */
        counts: z.array(ToolCount).max(L.maxCounts),
        /** Always null: how many more wait for a column is not known here. */
        countsNotConfirmed: z.null(),
        channels: z.strictObject({
          asOf: IsoTime.nullable(),
          uses: z.array(Uuid).max(SUPPORTING_DATABASE_API_LIMITS.maxChannels),
          usesCount: count,
          cannotTell: z.array(Uuid).max(SUPPORTING_DATABASE_API_LIMITS.maxChannels),
          cannotTellCount: count,
          scriptsNotRead: count,
        }),
      }),
    )
    .max(L.maxDatabases),
  channelsNote: z.literal(SUPPORTING_CHANNELS_NOTE),
});
export type SupportingDatabasesToolOutput = z.infer<typeof SupportingDatabasesToolOutputSchema>;

/** What the hub adds to fivo_count_database_rows: what the positions of the answer stand for. */
export const CountedColumnsSchema = ToolCount;
export type CountedColumns = z.infer<typeof CountedColumnsSchema>;
