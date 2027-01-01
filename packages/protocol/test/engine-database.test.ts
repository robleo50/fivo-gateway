import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  DATABASE_ERROR_CODES,
  DATABASE_FAST_RECIPES,
  DATABASE_RECIPES,
  DATABASE_SLOW_RECIPES,
  DATABASE_UI_STATES,
  ENGINE_DATABASE_GRANTED_COLUMNS,
  ENGINE_DATABASE_SESSION_FUNCTION_BODY,
  ENGINE_DATABASE_SETUP_SQL,
  LOGIN_READ_KINDS,
  LOGIN_TOO_WIDE_KINDS,
  PAST_LIMIT_STATES,
  SealError,
  attentionWords,
  configBodySchema,
  databaseProfileSchema,
  databaseStateWords,
  engineDatabaseInheritSql,
  engineDatabaseLoginSql,
  engineDatabaseOldServerSql,
  engineDatabasePayloadSchema,
  engineDatabaseReadArgsSchema,
  fromBase64Url,
  openCredentials,
  openDatabaseLogin,
  readArgsGatewayFeature,
  recipeAnswerSchemas,
  recipeDataSchemas,
  sealCredentials,
  sealDatabaseLogin,
} from '../src/index';
import type { DatabaseErrorCode } from '../src/index';

// M30 L3. Made-up values only.

function x25519(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const jwk = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  return { publicKey: fromBase64Url(jwk.x ?? ''), privateKey: fromBase64Url(jwk.d ?? '') };
}
const binding = { orgId: 'org-1', gatewayId: 'gw-1', engineId: 'eng-1' };
const login = {
  user: 'made_up_reader',
  password: 'made-up pass&=1',
  host: 'db.example.test',
  port: 5432,
  database: 'made_up_engine',
};
const profile = {
  kind: 'engine',
  system: 'postgres',
  host: 'db.example.test',
  port: 5432,
  database: 'made_up_engine',
  tls: { mode: 'verify' },
  credentials: { enc: 'ZW5j', ct: 'Y3Q' },
};

describe('the sealed database login', () => {
  const gateway = x25519();

  it('opens for the same organization, gateway and engine, and for no other', async () => {
    const sealed = await sealDatabaseLogin(gateway.publicKey, binding, login);
    expect(await openDatabaseLogin(gateway.privateKey, binding, sealed)).toEqual(login);
    await expect(
      openDatabaseLogin(gateway.privateKey, { ...binding, engineId: 'eng-2' }, sealed),
    ).rejects.toBeInstanceOf(SealError);
    await expect(openDatabaseLogin(x25519().privateKey, binding, sealed)).rejects.toBeInstanceOf(
      SealError,
    );
  });

  it('is not an engine login, and an engine login is not a database login', async () => {
    const database = await sealDatabaseLogin(gateway.publicKey, binding, login);
    const engine = await sealCredentials(gateway.publicKey, binding, {
      username: 'made-up-user',
      password: 'made-up pass',
    });
    // Positive control: each opens as what it is.
    expect((await openCredentials(gateway.privateKey, binding, engine)).username).toBe(
      'made-up-user',
    );
    await expect(openCredentials(gateway.privateKey, binding, database)).rejects.toBeInstanceOf(
      SealError,
    );
    const refused = await openDatabaseLogin(gateway.privateKey, binding, engine).catch(
      (error: unknown) => error as Error,
    );
    expect(refused).toBeInstanceOf(SealError);
    // The refusal names no value.
    expect((refused as Error).message).not.toContain('made-up');
  });
});

describe('the connection profile and the frames', () => {
  it('accepts a profile on an engine of the signed config, and a config without one as before', () => {
    const engine = {
      engine_id: 'eng-1',
      base_url: 'https://engine.example.invalid:8443',
      fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
      server_id: 'made-up-server',
    };
    const body = { org_id: 'org-1', gateway_id: 'gw-1', seq: 1, issued_at: 1 };
    const without = configBodySchema.parse({ ...body, engines: [engine] });
    expect('database' in (without.engines[0] ?? {})).toBe(false);
    const withProfile = configBodySchema.parse({
      ...body,
      engines: [{ ...engine, database: profile }],
    });
    expect(withProfile.engines[0]?.database).toMatchObject({
      schema: 'public',
      pack: 'engine_health_v1',
    });
  });

  it('refuses a profile with anything that is not a plain name, a known system or a TLS choice', () => {
    expect(databaseProfileSchema.safeParse(profile).success).toBe(true);
    for (const bad of [
      { database: 'made_up; DROP TABLE x' },
      { database: 'a"b' },
      { schema: 'Public"' },
      { schema: 'a.b' },
      { host: 'db example' },
      { host: 'user@db.example.test' },
      { system: 'sqlite' },
      { kind: 'external' },
      { tls: { mode: 'off' } },
      { tls: { mode: 'pin', fingerprint: 'AB:CD' } },
      { sql: 'SELECT 1' },
      { pack: 'custom' },
    ]) {
      expect(
        databaseProfileSchema.safeParse({ ...profile, ...bad }).success,
        JSON.stringify(bad),
      ).toBe(false);
    }
  });

  it('names eight recipes in two sets, and a live read names one of them and nothing else', () => {
    expect([...DATABASE_FAST_RECIPES, ...DATABASE_SLOW_RECIPES].sort()).toEqual(
      [...DATABASE_RECIPES].sort(),
    );
    expect(Object.keys(recipeAnswerSchemas).sort()).toEqual([...DATABASE_RECIPES].sort());
    expect(engineDatabaseReadArgsSchema.safeParse({ recipe: 'storage' }).success).toBe(true);
    for (const args of [{ recipe: 'tables' }, { recipe: 'storage', sql: 'SELECT 1' }, {}]) {
      expect(engineDatabaseReadArgsSchema.safeParse(args).success).toBe(false);
    }
  });

  it('lets no field through a pass that the schema does not name, and no text as a code', () => {
    const pass = {
      engine_id: 'eng-1',
      pass: 1,
      at: 1,
      sets: ['fast'],
      took_ms: 1,
      outcome: 'failed',
      code: 'database_error',
      sqlstate: '42501',
    };
    expect(engineDatabasePayloadSchema.safeParse(pass).success).toBe(true);
    for (const bad of [
      { message: 'permission denied for table made_up' },
      { sqlstate: 'permission denied' },
      { code: 'permission denied' },
      { too_wide: ['d_mc1'] },
      {
        recipes: {
          reachable: {
            status: 'ok',
            took_ms: 1,
            data: { ms: 1, server_version_num: 1, note: 'x' },
          },
        },
      },
      { recipes: { tables: { status: 'ok' } } },
    ]) {
      expect(
        engineDatabasePayloadSchema.safeParse({ ...pass, ...bad }).success,
        JSON.stringify(bad),
      ).toBe(false);
    }
  });
});

describe('M40: the facts of slice 2 on the wire', () => {
  const channel = '11111111-2222-4333-8444-555555555555';
  const cover = { channels_read: 1, not_granted: 0, not_reached: 0 };
  const oldest = {
    channel_id: channel,
    oldest_received_at: 1,
    messages_estimate: 9,
    estimate_from: 'statistics',
  };
  const counted = {
    state: 'counted',
    limit_days: 30,
    errored: false,
    past_limit: 12,
    capped: false,
    with_error: 7,
    queued: 7,
    unfinished: 0,
    removable: 2,
  };
  const pruning = (past?: unknown, over: Record<string, unknown> = {}) =>
    recipeDataSchemas.pruning.safeParse({
      channels: [past === undefined ? oldest : { ...oldest, past_limit: past }],
      ...cover,
      ...over,
    }).success;

  it('takes the count with its limit, the states without one, and a frame of an older gateway', () => {
    expect(pruning(counted, { limits_at: 5 })).toBe(true);
    // The parts overlap: together they may be more than the whole.
    expect(counted.with_error + counted.queued).toBeGreaterThan(counted.past_limit);
    for (const state of PAST_LIMIT_STATES.filter((s) => s !== 'counted')) {
      expect(pruning({ state }), state).toBe(true);
      // Nothing was counted, so no number can come with it: not even a zero.
      expect(pruning({ state, past_limit: 0 }), state).toBe(false);
    }
    expect(pruning()).toBe(true);
    expect(pruning(undefined, { limits_at: null })).toBe(true);
    const without = { ...counted, limit_days: undefined };
    for (const bad of [
      without,
      { ...counted, removable: 13 },
      { ...counted, with_error: 13 },
      { ...counted, past_limit: -1 },
      { ...counted, note: 'x' },
      { state: 'zero' },
    ]) {
      expect(pruning(bad), JSON.stringify(bad)).toBe(false);
    }
  });

  it('a drive is a digest, what it holds and two numbers: a path has no place', () => {
    const drive = {
      drive: '0123456789abcdef',
      holds: ['data', 'wal'],
      free_bytes: 1,
      total_bytes: 2,
    };
    const disk = (drives: unknown[], over: Record<string, unknown> = {}) =>
      recipeDataSchemas.disk.safeParse({ drives, complete: true, ...over }).success;
    expect(disk([drive])).toBe(true);
    expect(disk(Array(16).fill(drive))).toBe(true);
    for (const bad of [
      [],
      Array(17).fill(drive),
      [{ ...drive, drive: 'C:/pg/data' }],
      [{ ...drive, drive: '/srv/data' }],
      [{ ...drive, holds: ['/srv/data'] }],
      [{ ...drive, holds: [] }],
      [{ ...drive, path: '/srv/data' }],
      [{ ...drive, free_bytes: -1 }],
    ]) {
      expect(disk(bad), JSON.stringify(bad)).toBe(false);
    }
    expect(disk([drive], { folder: '/srv/data' })).toBe(false);
    expect(disk([drive], { complete: undefined })).toBe(false);
  });

  it('a live read of `disk` needs its own release; the other recipes do not', () => {
    for (const recipe of DATABASE_RECIPES) {
      expect(readArgsGatewayFeature('read.engine_database', { recipe }), recipe).toBe(
        recipe === 'disk' ? 'engine_database_disk' : 'engine_database',
      );
    }
  });
});

describe('the setup script', () => {
  it('holds no password, no default privileges and no monitoring role, and grants only the listed columns', () => {
    const sql = ENGINE_DATABASE_SETUP_SQL;
    expect(sql).not.toMatch(/PASSWORD\s+'/i);
    expect(sql).not.toMatch(/ALTER\s+DEFAULT\s+PRIVILEGES\s+(FOR|IN|GRANT)/i);
    // Its comment names the login Fivo is set up with now; no statement does.
    expect(sql.replace(/^\s*--.*$/gm, '')).not.toMatch(/pg_read_all|pg_monitor/);
    expect(sql).toContain('Optional.');
    expect(sql).not.toMatch(/GRANT\s+(ALL|SELECT\s+ON)/i);
    expect(sql).toContain('CONNECTION LIMIT 2');
    expect(sql).toContain(
      'NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS',
    );
    expect(sql).toContain('SET search_path = pg_catalog, pg_temp');
    // No content table and no text column is in any list.
    const columns = Object.values(ENGINE_DATABASE_GRANTED_COLUMNS).flat() as string[];
    for (const never of ['connector_name', 'content', 'attachment', 'source', 'server_id']) {
      expect(columns).not.toContain(never);
    }
    for (const table of ['d_mc', 'd_mcm', 'd_ma']) {
      expect(Object.keys(ENGINE_DATABASE_GRANTED_COLUMNS)).not.toContain(table);
    }
  });

  it('gives back only numbers from the session function: no query text, no address, no name', () => {
    const body = ENGINE_DATABASE_SESSION_FUNCTION_BODY;
    for (const never of [
      'query,',
      ' query ',
      'client_addr',
      'client_hostname',
      'application_name',
      '%',
    ]) {
      expect(body).not.toContain(never);
    }
    expect(body).toContain('usename = current_user');
  });
});

describe('M40: the words of a state', () => {
  const all = { gatewayReadsAll: true };
  /** Anything that would tell a person to give the login more. */
  const WIDEN = /pg_read_all_data|pg_monitor|GRANT|more rights/i;

  it('never tells an older gateway’s owner to widen the login, in any state, code or kind', () => {
    let seen = 0;
    for (const gatewayReadsAll of [false, null]) {
      for (const state of DATABASE_UI_STATES) {
        for (const code of [null, ...DATABASE_ERROR_CODES]) {
          for (const tooWide of [[], ...LOGIN_TOO_WIDE_KINDS.map((kind) => [kind])]) {
            const words = databaseStateWords(state, { gatewayReadsAll, code, tooWide });
            expect(words.nextStep, `${state} ${code} ${tooWide.join()}`).not.toMatch(WIDEN);
            seen += 1;
          }
        }
      }
    }
    expect(seen).toBeGreaterThan(1000);
    // Control: the pattern does find the words for a gateway that accepts such a login.
    expect(databaseStateWords('not_set_up', all).nextStep).toMatch(WIDEN);
    expect(
      databaseStateWords('login_too_wide', { ...all, tooWide: ['superuser'] }).nextStep,
    ).toMatch(WIDEN);
  });

  it('an older gateway that refused a login for reading is updated first; a right to write is taken away', () => {
    const old = { gatewayReadsAll: false };
    for (const kind of LOGIN_READ_KINDS) {
      expect(databaseStateWords('login_too_wide', { ...old, tooWide: [kind] }).nextStep).toContain(
        'Update the gateway',
      );
    }
    const write = databaseStateWords('login_too_wide', { ...old, tooWide: ['write_right'] });
    expect(write.nextStep).toContain('takes away');
    expect(write.nextStep).not.toContain('Update');
    const both = databaseStateWords('login_too_wide', {
      ...old,
      tooWide: ['write_right', 'message_content'],
    });
    expect(both.nextStep).toMatch(/Update the gateway.*takes away/);
  });

  it('says "Working" alone only for a login whose rights are in effect', () => {
    const words = (login: { reads: 'all' | 'limited'; monitor: boolean; notInherited: never[] }) =>
      databaseStateWords('working', { ...all, login }).title;
    expect(words({ reads: 'all', monitor: true, notInherited: [] })).toBe('Working');
    expect(words({ reads: 'all', monitor: false, notInherited: [] })).not.toBe('Working');
    expect(words({ reads: 'limited', monitor: true, notInherited: [] })).not.toBe('Working');
    for (const role of ['pg_read_all_data', 'pg_monitor'] as const) {
      const idle = databaseStateWords('working', {
        ...all,
        login: { reads: 'all', monitor: true, notInherited: [role] },
      });
      expect(idle.title).toBe('Working, with limited rights');
      expect(idle.nextStep).toContain(role);
    }
  });

  /**
   * The class of the fault found in slice 1: a next step that does not fit the cause. Each code is
   * held to what it proves. A pass that got past the sign-in has proved the address, the
   * certificate and the login, so none of its words may send a person there.
   */
  it('every code of a failed pass has words of its own, and a step only about what failed', () => {
    const CAUSES: Record<DatabaseErrorCode, { signedIn: boolean; says: RegExp }> = {
      not_supported: { signedIn: false, says: /PostgreSQL/ },
      no_login: { signedIn: false, says: /user name and the password again/ },
      clear_text_refused: { signedIn: false, says: /encrypted connection/ },
      connect_failed: { signedIn: false, says: /host and the port/ },
      connect_timeout: { signedIn: false, says: /host and the port/ },
      tls_failed: { signedIn: false, says: /certificate of the CA/ },
      tls_not_offered: { signedIn: false, says: /Switch TLS on/ },
      certificate_mismatch: { signedIn: false, says: /pins the new one/ },
      auth_failed: { signedIn: false, says: /enters the login again/ },
      login_too_wide: { signedIn: true, says: /takes away the rights/ },
      self_test_failed: { signedIn: true, says: /only reads/ },
      not_an_engine_database: { signedIn: true, says: /name of the database or of the schema/ },
      not_granted: { signedIn: true, says: /member of pg_read_all_data and pg_monitor/ },
      not_available: { signedIn: true, says: /pg_monitor/ },
      not_same_machine: { signedIn: true, says: /nothing to correct/ },
      statement_timeout: { signedIn: true, says: /load of the server/ },
      lock_timeout: { signedIn: true, says: /holds the lock/ },
      time_limit: { signedIn: true, says: /load of the server/ },
      bad_answer: { signedIn: true, says: /support/ },
      busy: { signedIn: true, says: /one reading at a time/ },
      database_error: { signedIn: true, says: /server’s log/ },
    };
    const SENT_AWAY =
      /host and the port|check(s)? the address|certificate|enters the (login|user name)|firewall/i;
    const titles = new Map<string, string>();
    for (const code of DATABASE_ERROR_CODES) {
      const words = databaseStateWords('not_reachable', { ...all, code });
      const { signedIn, says } = CAUSES[code];
      expect(words.nextStep, code).toMatch(says);
      expect(words.nextStep.length, code).toBeLessThanOrEqual(400);
      if (signedIn) {
        expect(`${words.title} ${words.nextStep}`, code).not.toMatch(SENT_AWAY);
        expect(words.title, code).not.toMatch(/not reachable/i);
      }
      expect(words, code).not.toEqual(databaseStateWords('not_reachable', all));
      expect(titles.has(words.title), `${code} has the title of ${titles.get(words.title)}`).toBe(
        false,
      );
      titles.set(words.title, code);
      // Never "widen" for an older gateway: its update comes first where a right is missing.
      const old = databaseStateWords('not_reachable', { gatewayReadsAll: false, code });
      expect(old.nextStep, code).not.toMatch(WIDEN);
      if (code === 'not_granted') expect(old.nextStep).toMatch(/Update the engine’s gateway/);
    }
    // Control: the pattern does find a step that sends a person away.
    expect(
      databaseStateWords('not_reachable', { ...all, code: 'connect_failed' }).nextStep,
    ).toMatch(SENT_AWAY);
  });

  it('a role without effect, a database that is not there and a reading that is only old', () => {
    const idle = databaseStateWords('not_reachable', {
      ...all,
      code: 'not_granted',
      login: { reads: 'limited', monitor: false, notInherited: ['pg_read_all_data'] },
    });
    expect(idle.nextStep).toMatch(/pg_read_all_data, but that has no effect.*runs the statement/);
    const gone = databaseStateWords('not_reachable', {
      ...all,
      code: 'database_error',
      sqlstate: '3D000',
    });
    expect(gone.nextStep).toMatch(/name of the database/);
    // No code: the newest pass worked and is more than 20 minutes old. Nothing failed.
    const old = databaseStateWords('not_reachable', { ...all, code: null });
    expect(old.nextStep).toMatch(/more than 20 minutes.*gateway is connected/);
    expect(old.nextStep).not.toMatch(/address|certificate|login/);
  });

  it('tells no encryption apart from a certificate that was not accepted', () => {
    const none = databaseStateWords('not_reachable', { ...all, code: 'tls_not_offered' });
    const bad = databaseStateWords('not_reachable', { ...all, code: 'tls_failed' });
    expect(none.title).toBe('The server offers no encryption');
    expect(none.nextStep).toContain('Switch TLS on');
    expect(bad.title).not.toBe(none.title);
    // An older gateway sends one code for both, so its words name both causes.
    const old = databaseStateWords('not_reachable', { gatewayReadsAll: false, code: 'tls_failed' });
    expect(old.nextStep).toMatch(/no encryption, or its certificate/);
  });
});

describe('M40: the statements for the database administrator', () => {
  it('hold a placeholder for the password, and the line for a role with no effect fits the version', () => {
    expect(engineDatabaseLoginSql()).toBe(
      "CREATE ROLE fivo_reader LOGIN PASSWORD '<choose-a-password>';\nGRANT pg_read_all_data, pg_monitor TO fivo_reader;",
    );
    expect(engineDatabaseOldServerSql()).not.toMatch(/pg_read_all_data|PASSWORD/);
    expect(engineDatabaseInheritSql(150012, ['pg_monitor'])).toBe('ALTER ROLE <login> INHERIT;');
    expect(engineDatabaseInheritSql(160000, ['pg_read_all_data', 'pg_monitor'])).toBe(
      'GRANT pg_read_all_data, pg_monitor TO <login> WITH INHERIT TRUE;',
    );
  });
});

describe('the words of what needs attention', () => {
  it('channels without a limit: one holds, several hold', () => {
    const says = (channels: number, numbers: Record<string, number>) =>
      attentionWords({
        code: 'channels_no_limit',
        level: 'check',
        at: '2026-12-24T12:00:00.000Z',
        channels,
        numbers,
      });
    const size = { stored_bytes: 31 * 1024 ** 3 };
    expect(says(1, size)).toBe(
      '1 channel without a pruning limit: the pruner removes nothing there. It holds 31 GB.',
    );
    expect(says(3, size)).toBe(
      '3 channels without a pruning limit: the pruner removes nothing there. They hold 31 GB.',
    );
    expect(says(1, { channels_size_not_known: 1 })).toContain('How much it holds is not known.');
    expect(says(3, { channels_size_not_known: 3 })).toContain('How much they hold is not known.');
  });
});
