import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  COUNT_TIME_ZONE,
  GATEWAY_FEATURES_NOT_RELEASED,
  READ_COMMANDS,
  SCREENER_COMMON_NAMES,
  SCREENER_PERSONAL_PATTERN,
  SCREENER_VALUE_PATTERNS,
  SUPPORTING_DATABASE_COMMANDS,
  SUPPORTING_DATABASE_REMOVE_SQL,
  SUPPORTING_DATABASE_SETUP_SQL,
  SealError,
  configBodySchema,
  databaseObjectName,
  databaseTestShownSchema,
  fromBase64Url,
  gatewayFeatureMinimum,
  gatewayVersionAtLeast,
  grantedColumns,
  holdsPersonalWord,
  knownCountTimeZone,
  openCredentials,
  openDatabaseLogin,
  openSupportingDatabaseLogin,
  readArgsGatewayFeature,
  readArgsSchemas,
  readResultSchemas,
  readRules,
  ruleIsExact,
  ruleWords,
  ruleWordsPass,
  safeReadResult,
  screenerFactsBody,
  screenerWordsBody,
  sealCredentials,
  sealDatabaseLogin,
  sealSupportingDatabaseLogin,
  supportingDatabaseGrantSql,
  valuePatternsOf,
} from '../src/index';

// M30 L6. Made-up values only.

function x25519(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const jwk = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  return { publicKey: fromBase64Url(jwk.x ?? ''), privateKey: fromBase64Url(jwk.d ?? '') };
}
const login = {
  user: 'made_up',
  password: 'made-up-value',
  host: 'db.example.test',
  port: 5432,
  database: 'results',
};

describe('the sealed login of a supporting database', () => {
  const binding = { orgId: 'org-1', gatewayId: 'gw-1', databaseId: 'one-id' };
  /** The same ids for the other two kinds: only the purpose and the inner kind tell them apart. */
  const asEngine = { orgId: 'org-1', gatewayId: 'gw-1', engineId: 'one-id' };

  it('opens for its organization, gateway and database, and for no other', async () => {
    const { publicKey, privateKey } = x25519();
    const sealed = await sealSupportingDatabaseLogin(publicKey, binding, login);
    expect(await openSupportingDatabaseLogin(privateKey, binding, sealed)).toEqual(login);
    for (const other of [{ orgId: 'org-2' }, { gatewayId: 'gw-2' }, { databaseId: 'two' }]) {
      await expect(
        openSupportingDatabaseLogin(privateKey, { ...binding, ...other }, sealed),
      ).rejects.toThrow(SealError);
    }
    await expect(openSupportingDatabaseLogin(x25519().privateKey, binding, sealed)).rejects.toThrow(
      SealError,
    );
  });

  it('none of the three kinds of login opens as another, with the same ids', async () => {
    const { publicKey, privateKey } = x25519();
    const kinds = {
      engine: {
        sealed: await sealCredentials(publicKey, asEngine, { username: 'a', password: 'b' }),
        open: (sealed: { enc: string; ct: string }) =>
          openCredentials(privateKey, asEngine, sealed) as Promise<unknown>,
      },
      engineDatabase: {
        sealed: await sealDatabaseLogin(publicKey, asEngine, login),
        open: (sealed: { enc: string; ct: string }) =>
          openDatabaseLogin(privateKey, asEngine, sealed) as Promise<unknown>,
      },
      supporting: {
        sealed: await sealSupportingDatabaseLogin(publicKey, binding, login),
        open: (sealed: { enc: string; ct: string }) =>
          openSupportingDatabaseLogin(privateKey, binding, sealed) as Promise<unknown>,
      },
    };
    for (const [from, { sealed }] of Object.entries(kinds)) {
      for (const [as, { open }] of Object.entries(kinds)) {
        if (from === as) await expect(open(sealed), from).resolves.toBeDefined();
        else await expect(open(sealed), `${from} as ${as}`).rejects.toThrow(SealError);
      }
    }
  });
});

describe('the answer of a test', () => {
  const passed = {
    database_id: 'd1',
    at: 1,
    outcome: 'ok',
    screener: 'ready',
    counts: 'ready',
  };
  const tested = {
    connection: '00000000-0000-4000-8000-0000000000a1',
    columns: '00000000-0000-4000-8000-0000000000a2',
  };
  it('says both what it found of the screener and of the counts, or it is no answer', () => {
    const wire = readResultSchemas['read.database_test'];
    expect(wire.safeParse({ ...passed, tested }).success).toBe(true);
    expect(wire.safeParse({ ...passed, counts: undefined }).success).toBe(false);
    expect(wire.safeParse({ ...passed, screener: undefined }).success).toBe(false);
    expect(wire.safeParse({ ...passed, counts: 'a made-up column' }).success).toBe(false);
    expect(
      wire.safeParse({ database_id: 'd1', at: 1, outcome: 'failed', code: 'auth_failed' }).success,
    ).toBe(true);
  });
  it('names its marks to the hub alone', () => {
    expect(databaseTestShownSchema.safeParse(passed).success).toBe(true);
    expect(databaseTestShownSchema.safeParse({ ...passed, tested }).success).toBe(false);
    // The filter of an agent's answer hides them, should one ever ask.
    const filtered = JSON.stringify(safeReadResult('read.database_test', { ...passed, tested }));
    expect(filtered).not.toContain(tested.connection);
    expect(filtered).not.toContain(tested.columns);
  });
});

describe('the signed config and the feature', () => {
  const config = { org_id: 'o', gateway_id: 'g', seq: 1, issued_at: 1, engines: [] };
  const database = {
    database_id: 'd1',
    marks: {
      connection: '00000000-0000-4000-8000-0000000000a1',
      columns: '00000000-0000-4000-8000-0000000000a2',
    },
    engine_ids: ['e1'],
    system: 'postgres',
    host: 'db.example.test',
    port: 5432,
    database: 'Results DB',
    tls: { mode: 'verify' },
    credentials: { enc: 'AA', ct: 'AA' },
    agents_may_ask: false,
    columns: [],
    counts: [],
  };

  it('takes a list of databases, needs none, and refuses a key it does not know', () => {
    expect(configBodySchema.parse(config).databases).toBeUndefined();
    expect(configBodySchema.parse({ ...config, databases: [database] }).databases).toHaveLength(1);
    const bad = [
      { ...database, sql: 'SELECT 1' },
      { ...database, marks: undefined },
      { ...database, marks: { ...database.marks, columns: 'planted.name' } },
      { ...database, engine_ids: [] },
      { ...database, database: 'x\0y' },
      {
        ...database,
        columns: [
          { schema: 'a', table: 'b', column: 'c', type: 't', kind: 'text', label: 'identifier' },
        ],
      },
    ];
    for (const one of bad) {
      expect(configBodySchema.safeParse({ ...config, databases: [one] }).success).toBe(false);
    }
    expect(
      configBodySchema.safeParse({ ...config, databases: Array(11).fill(database) }).success,
    ).toBe(false);
  });

  it('is of no published gateway: none is sent the part or asked a read, 0.1.58 neither', () => {
    expect(GATEWAY_FEATURES_NOT_RELEASED).toContain('supporting_databases');
    const minimum = gatewayFeatureMinimum('supporting_databases');
    for (const version of ['0.1.57', 'gateway-v0.1.58', '0.99.0']) {
      expect(gatewayVersionAtLeast(version, minimum), version).toBe(false);
    }
    for (const command of SUPPORTING_DATABASE_COMMANDS) {
      expect(READ_COMMANDS).toContain(command);
      expect(readArgsGatewayFeature(command)).toBe('supporting_databases');
    }
  });

  it('holds a name to 63 bytes, not characters', () => {
    expect(databaseObjectName.safeParse('é'.repeat(31)).success).toBe(true);
    expect(databaseObjectName.safeParse('é'.repeat(32)).success).toBe(false);
    expect(databaseObjectName.safeParse(`a "b".'c'; --`).success).toBe(true);
  });
});

describe('the four reads', () => {
  it('take no condition, no column and no SQL from a caller', () => {
    const count = readArgsSchemas['read.database_count'];
    expect(count.safeParse({ database_id: 'd', count_id: 'c' }).success).toBe(true);
    for (const more of [
      { where: '1=1' },
      { column: 'x' },
      { sql: 'x' },
      { words: [] },
      { admin: false },
    ]) {
      expect(count.safeParse({ database_id: 'd', count_id: 'c', ...more }).success).toBe(false);
    }
  });

  it('hide from an agent every name that only an admin is answered', () => {
    const head = { database_id: 'd1', at: 1, outcome: 'login_too_wide', too_wide: ['other_table'] };
    const wide = {
      ...head,
      wide_names: [{ schema: 'public', table: 'zqtable', column: 'zqcolumn' }],
    };
    for (const command of SUPPORTING_DATABASE_COMMANDS) {
      const value = command === 'read.database_count' ? { ...wide, count_id: 'c' } : wide;
      expect(readResultSchemas[command].safeParse(value).success, command).toBe(true);
      const safe = safeReadResult(command, value);
      expect(JSON.stringify(safe.value), command).not.toContain('zq');
      expect(safe.unlisted, command).toEqual([]);
      expect((safe.value as { too_wide: string[] }).too_wide).toEqual(['other_table']);
    }
    const confirmed = {
      ...head,
      outcome: 'ok',
      confirmed: [
        {
          schema: 'public',
          table: 'results',
          column: 'status',
          kind: 'text',
          label: 'code',
          state: 'there',
        },
      ],
      tables: [
        {
          schema: 'public',
          table: 'zqtable',
          what: 'table',
          row_security: false,
          rules: ['zqrule'],
          columns: [],
        },
      ],
    };
    const safe = JSON.stringify(safeReadResult('read.database_structure', confirmed).value);
    expect(safe).toContain('results');
    expect(safe).not.toContain('zq');
  });
});

describe('the time zone of a count', () => {
  it('takes UTC and every place a browser names, and no offset or short name', () => {
    for (const zone of ['UTC', 'America/New_York', ...Intl.supportedValuesOf('timeZone')]) {
      expect.soft(knownCountTimeZone(zone), zone).toBe(true);
    }
    for (const zone of [
      ...['', '+01', '-05:00', '01:00', 'UTC+1', 'GMT+5', 'Etc/GMT+5', 'Etc/GMT-14', 'EST5EDT'],
      // PostgreSQL keeps winter time in these all year, a browser does not.
      ...['CET', 'EET', 'MET', 'WET', 'EST', 'CST', 'Z', 'utc', 'america/new_york'],
      ...['Europe/X', 'Europe/X+1', 'America/New_York ', 'America/New_York\n', 'Made/Up'],
    ]) {
      expect.soft(knownCountTimeZone(zone), zone).toBe(false);
    }
  });
  it('is the same form in the table of the counts (0200)', () => {
    const migration = readFileSync(
      new URL('../../../db/migrations/0200_supporting_databases.sql', import.meta.url),
      'utf8',
    );
    expect(migration).toContain(`time_zone ~ '${COUNT_TIME_ZONE.source.replaceAll('\\/', '/')}'`);
  });
});

describe('the lists of the screener', () => {
  it('are common names, each once, in lower-case letters', () => {
    expect(SCREENER_COMMON_NAMES.length).toBeGreaterThan(300);
    expect(new Set(SCREENER_COMMON_NAMES).size).toBe(SCREENER_COMMON_NAMES.length);
    for (const name of SCREENER_COMMON_NAMES) expect(name).toMatch(/^[a-z]{2,}$/);
  });

  it('hold no backslash, so PostgreSQL and JavaScript read them alike', () => {
    for (const pattern of [...Object.values(SCREENER_VALUE_PATTERNS), SCREENER_PERSONAL_PATTERN]) {
      expect(pattern).not.toContain('\\');
    }
  });

  it('match what looks personal and pass plain codes', () => {
    const cases: [string, string][] = [
      ['60601', 'digits'],
      ['1/2/1980', 'date'],
      ['Mar 3', 'date'],
      ['123-45-6789', 'ssn'],
      ['555-0100', 'phone'],
      ['a@example.test', 'address'],
      ['198.51.100.200', 'address'],
      ['SMITH', 'name'],
      ['mary_01', 'name'],
      ['two words', 'words'],
      ['a\u00a0b', 'words'],
      ['Zoë', 'words'],
    ];
    for (const [value, pattern] of cases) expect(valuePatternsOf(value), value).toContain(pattern);
    for (const code of ['NEW', 'IN_PROGRESS', 'A1', '42', 'NOT-SENT', 'smithereens']) {
      expect(valuePatternsOf(code), code).toEqual([]);
    }
  });

  it('read a listed word in a name however it is written, and no word inside another', () => {
    for (const name of [
      'patient_id',
      'PatientZip',
      'DOB',
      'pt_age',
      'clinicCode',
      'ZIP5',
      'last',
      'rec_name',
      'recordNo',
      'accession',
    ]) {
      expect(holdsPersonalWord(name), name).toBe(true);
    }
    for (const name of [
      'status',
      'message',
      'stage',
      'capacity',
      'template',
      'last_update',
      'lvl',
      'record_state',
    ]) {
      expect(holdsPersonalWord(name), name).toBe(false);
    }
  });
});

describe('a check rule as a list of words', () => {
  it('reads the forms PostgreSQL writes, each for its own type, and nothing else', () => {
    expect(ruleWords('text', 'st', "CHECK ((st = ANY (ARRAY['A'::text, 'it''s'::text])))")).toEqual(
      ['A', "it's"],
    );
    expect(
      ruleWords(
        'varchar',
        '"S t"',
        `CHECK ((("S t")::text = ANY ((ARRAY['A'::character varying, 'B'::character varying])::text[])))`,
      ),
    ).toEqual(['A', 'B']);
    // The same rule after pg_dump and a restore.
    expect(
      ruleWords(
        'varchar',
        '"S t"',
        `CHECK ((("S t")::text = ANY (ARRAY[('A'::character varying)::text, ('B'::character varying)::text])))`,
      ),
    ).toEqual(['A', 'B']);
    expect(ruleWords('int4', 'n', 'CHECK ((n = ANY (ARRAY[1, 2])))')).toEqual(['1', '2']);
    expect(ruleWords('int8', 'n', 'CHECK ((n = ANY (ARRAY[(1)::bigint, (2)::bigint])))')).toEqual([
      '1',
      '2',
    ]);
    const unread: [string, string][] = [
      ['text', "CHECK (((st = ANY (ARRAY['A'::text])) OR (length(st) > 3)))"],
      ['text', "CHECK ((st = ANY (ARRAY['A'::text])) OR (st = ANY (ARRAY['B'::text])))"],
      ['text', "CHECK ((other = ANY (ARRAY['A'::text])))"],
      ['text', "CHECK ((st OPERATOR(public.=) ANY (ARRAY['A'::text])))"],
      ['text', "CHECK ((st = ANY (ARRAY['A'::text, public.f()])))"],
      ['text', "CHECK ((st = ANY (ARRAY[E'A\\\\'::text])))"],
      ['text', "CHECK ((st = ANY (ARRAY['A\\B'::text])))"],
      ['text', "CHECK ((st = ANY (ARRAY['A'::public.text])))"],
      ['text', "CHECK ((st = ANY (ARRAY['A'::text]))) NOT VALID"],
      ['text', "CHECK ((st = ANY (ARRAY['A'::text]))) NO INHERIT"],
      ['text', "CHECK ((st = ANY (ARRAY['A'::text]))) NOT ENFORCED"],
      ['text', "CHECK (((st = ANY (ARRAY['A'::text])) OR (st IS NULL)))"],
      ['text', "CHECK ((st = 'A'::text))"],
      ['text', 'CHECK ((st = ANY (ARRAY[])))'],
      // A form of another type: the word would not be the column's.
      ['text', "CHECK ((st = ANY (ARRAY['A'::bpchar])))"],
      ['text', 'CHECK ((st = ANY (ARRAY[1, 2])))'],
      ['bpchar', "CHECK ((st = ANY (ARRAY['A'::text])))"],
      ['varchar', "CHECK ((st = ANY (ARRAY['A'::text])))"],
      ['varchar', "CHECK (((st)::text = ANY (ARRAY['A'::text, 'B'::text])))"],
      [
        'varchar',
        "CHECK (((st)::text = ANY ((ARRAY['A'::character varying(1), 'B'::character varying])::text[])))",
      ],
      ['int4', "CHECK ((st = ANY (ARRAY['1'::text])))"],
      ['uuid', "CHECK ((st = ANY (ARRAY['A'::text])))"],
    ];
    for (const [type, rule] of unread) {
      expect(ruleWords(type, 'st', rule), rule).toBeUndefined();
    }
  });

  it('keeps a blank at the end where it is part of the word, and cuts padding alone', () => {
    const cases: [string, string, string[], boolean][] = [
      ['bpchar', "CHECK ((st = ANY (ARRAY['NEW'::bpchar, 'N  '::bpchar])))", ['NEW', 'N'], true],
      ['text', "CHECK ((st = ANY (ARRAY['NEW'::text, 'ERR '::text])))", ['NEW', 'ERR '], false],
      [
        'varchar',
        "CHECK (((st)::text = ANY ((ARRAY['NEW '::character varying, 'ERR'::character varying])::text[])))",
        ['NEW ', 'ERR'],
        false,
      ],
      [
        'varchar',
        "CHECK (((st)::text = ANY (ARRAY[('NEW '::character varying)::text, ('ERR'::character varying)::text])))",
        ['NEW ', 'ERR'],
        false,
      ],
      ['text', "CHECK ((st = ANY (ARRAY[' NEW'::text, 'IN IT'::text])))", [' NEW', 'IN IT'], true],
      // The words of the pattern itself, inside a word.
      ['text', "CHECK ((st = ANY (ARRAY['a ''::text, '::text])))", ["a '::text, "], false],
      ['text', "CHECK ((st = ANY (ARRAY['x '''::text, '::text'::text])))", ["x '", '::text'], true],
    ];
    for (const [type, rule, words, exact] of cases) {
      expect(ruleWords(type, 'st', rule), rule).toEqual(words);
      expect(ruleIsExact(words), rule).toBe(exact);
    }
  });

  it('blocks a text column on any rule it does not read in full; a whole number keeps its sample', () => {
    const list = "CHECK ((st = ANY (ARRAY['B'::text, 'A'::text, 'C'::text])))";
    const shorter = "CHECK ((st = ANY (ARRAY['C'::text, 'A'::text])))";
    const odd = 'CHECK ((length(st) < 9))';
    const rule = (def: string, plain = true, own = true) => ({ def, plain, own });
    expect(readRules('text', 'st', [])).toEqual({ state: 'read', words: undefined });
    expect(readRules('text', 'st', [rule(list)])).toEqual({
      state: 'read',
      words: ['A', 'B', 'C'],
    });
    // Several rules, in any order: what all of them allow.
    for (const rules of [
      [rule(list), rule(shorter)],
      [rule(shorter), rule(list)],
    ]) {
      expect(readRules('text', 'st', rules)).toEqual({ state: 'read', words: ['A', 'C'] });
    }
    // One rule that is not read is enough, wherever it stands and whatever the other says.
    for (const rules of [
      [rule(odd)],
      [rule(list), rule(odd)],
      [rule(odd), rule(list)],
      // Of several columns, not validated, not shared (`plain` is false), or on a table below.
      [rule(list, false)],
      [rule(list), rule(odd, true, false)],
      [rule(list), rule(list, false, false)],
    ]) {
      expect(readRules('text', 'st', rules)).toEqual({ state: 'rule_not_read' });
    }
    // A rule of a table below that is read blocks nothing and is no list of the whole table.
    expect(readRules('text', 'st', [rule(shorter, true, false)])).toEqual({
      state: 'read',
      words: undefined,
    });
    expect(readRules('text', 'st', [rule(list), rule(shorter, true, false)])).toEqual({
      state: 'read',
      words: ['A', 'B', 'C'],
    });
    expect(
      readRules('text', 'st', [
        rule(list),
        rule("CHECK ((st = ANY (ARRAY['A '::text])))", true, false),
      ]),
    ).toEqual({ state: 'blank_at_end' });
    // A rule cannot change how a whole number is written.
    const numbers = 'CHECK ((n = ANY (ARRAY[1, 2])))';
    expect(readRules('int4', 'n', [rule('CHECK ((n > 0))')])).toEqual({
      state: 'read',
      words: undefined,
    });
    expect(readRules('int4', 'n', [rule('CHECK ((n > 0))'), rule(numbers)])).toEqual({
      state: 'read',
      words: ['1', '2'],
    });
    expect(readRules('int4', 'n', [rule(numbers, false)])).toEqual({
      state: 'read',
      words: undefined,
    });
  });

  it('takes no name, number of a person or odd character as a word of a rule', () => {
    expect(ruleWordsPass(['in progress', 'done'])).toBe(true);
    for (const word of ['', 'Mary', '60601', '1/2/1980', 'a@b', 'Zoë', 'x'.repeat(64)]) {
      expect(ruleWordsPass(['done', word]), word).toBe(false);
    }
  });
});

describe('the scripts', () => {
  it('hold no password and give no table right in the first', () => {
    for (const sql of [SUPPORTING_DATABASE_SETUP_SQL, SUPPORTING_DATABASE_REMOVE_SQL]) {
      expect(sql).not.toMatch(/PASSWORD\s+'/i);
      expect(sql).not.toMatch(/ALTER\s+DEFAULT\s+PRIVILEGES/i);
    }
    // The only role that is given a table is the screener's own.
    const grants = SUPPORTING_DATABASE_SETUP_SQL.match(/GRANT SELECT[^']*/g) ?? [];
    expect(grants).toEqual(['GRANT SELECT ON TABLE %I.%I TO fivo_screener']);
    expect(SUPPORTING_DATABASE_SETUP_SQL).toContain(screenerFactsBody());
    expect(SUPPORTING_DATABASE_SETUP_SQL).toContain(screenerWordsBody());
  });

  it('keep a value a value: no cast of it in the functions but between the text types', () => {
    for (const body of [screenerFactsBody(), screenerWordsBody()]) {
      expect(body).toContain("format('concat(x.%I)', v_column)");
      expect(body.match(/x\.%I::text/g)).toHaveLength(1);
      // The end marks of the script do not stand inside a body.
      expect(body).not.toMatch(/\$(body|make|fivo)\$/);
    }
  });

  it('write a hostile name into the second script so that it can end nothing', () => {
    const names = [`$list$; DROP TABLE x; --`, `'; :v /* */ \\`, `a"b\n.é😀`];
    const [schema = '', table = '', column = ''] = names;
    const sql = supportingDatabaseGrantSql([{ schema, table, column }]);
    const list = /v_list constant jsonb := \$list\$([^$]*)\$list\$/.exec(sql)?.[1] ?? '';
    expect(JSON.parse(list)).toEqual([names]);
    expect(list).toMatch(/^[A-Za-z0-9_ "\\[\],\n]*$/);
    expect(() => supportingDatabaseGrantSql([], `x'; --`)).toThrow('not a login name');
  });

  it('grant each column of the counts once', () => {
    const count = { schema: 's', table: 't', code_column: 'c', time_column: 'at' };
    expect(
      grantedColumns([
        { count_id: '1', ...count },
        { count_id: '2', ...count, code_column: 'd' },
      ]).map(({ column }) => column),
    ).toEqual(['c', 'at', 'd']);
    expect(grantedColumns([])).toEqual([]);
  });
});
