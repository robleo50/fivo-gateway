import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  DATABASE_FAST_RECIPES,
  DATABASE_RECIPES,
  DATABASE_SLOW_RECIPES,
  ENGINE_DATABASE_GRANTED_COLUMNS,
  ENGINE_DATABASE_SESSION_FUNCTION_BODY,
  ENGINE_DATABASE_SETUP_SQL,
  SealError,
  configBodySchema,
  databaseProfileSchema,
  engineDatabasePayloadSchema,
  engineDatabaseReadArgsSchema,
  fromBase64Url,
  openCredentials,
  openDatabaseLogin,
  recipeAnswerSchemas,
  sealCredentials,
  sealDatabaseLogin,
} from '../src/index';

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

  it('names seven recipes in two sets, and a live read names one of them and nothing else', () => {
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

describe('the setup script', () => {
  it('holds no password, no default privileges and no monitoring role, and grants only the listed columns', () => {
    const sql = ENGINE_DATABASE_SETUP_SQL;
    expect(sql).not.toMatch(/PASSWORD\s+'/i);
    expect(sql).not.toMatch(/ALTER\s+DEFAULT\s+PRIVILEGES\s+(FOR|IN|GRANT)/i);
    expect(sql).not.toMatch(/pg_read_all|pg_monitor/);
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
