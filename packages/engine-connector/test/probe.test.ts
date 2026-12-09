import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { PROBE_CHANNEL_NAME, PROBE_MESSAGES, ServerIdMismatchError, runProbe } from '../src';
import type { ProbeOptions } from '../src';
import { main } from '../src/cli';
import { FakeMirth } from './helpers/fake-mirth';
import type { FakeMirthOptions } from './helpers/fake-mirth';

const EXISTING = '99999999-8888-4777-8666-555555555555';
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;

let fake: FakeMirth | undefined;
const dirs: string[] = [];
afterEach(async () => {
  await fake?.close();
  fake = undefined;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

async function setup(
  phase: 'a' | 'b',
  options: FakeMirthOptions = {},
): Promise<{ fake: FakeMirth; probe: ProbeOptions; out: string }> {
  const server = await FakeMirth.start(options);
  fake = server;
  const out = mkdtempSync(path.join(tmpdir(), 'fivo-probe-test-'));
  dirs.push(out);
  return {
    fake: server,
    out,
    probe: {
      phase,
      target: server.url,
      fingerprint: server.fingerprint,
      serverId: server.serverId,
      outDir: out,
      user: server.user,
      password: server.password,
      pollDelayMs: 1,
    },
  };
}

function readAll(dir: string): string {
  return readdirSync(dir)
    .map((file) => `${file}\n${readFileSync(path.join(dir, file), 'utf8')}`)
    .join('\n');
}

const line = (r: { method: string; path: string }): string => `${r.method} ${r.path}`;

describe('probe, both phases', () => {
  it('stops when the engine has a different server id, and still logs out', async () => {
    for (const phase of ['a', 'b'] as const) {
      const { fake: server, probe } = await setup(phase, {
        channels: { [EXISTING]: 'made-up existing channel' },
      });
      await expect(
        runProbe({ ...probe, serverId: '00000000-1111-4222-8333-444444444444' }),
      ).rejects.toBeInstanceOf(ServerIdMismatchError);
      expect(server.requests.map(line)).toEqual([
        'POST /api/users/_login',
        'GET /api/server/id',
        'POST /api/users/_logout',
      ]);
      expect(readFileSync(path.join(probe.outDir, 'summary.md'), 'utf8')).toContain('FAILED');
      await server.close();
    }
  });

  it('sends X-Requested-With: OpenAPI on every call and asks for JSON where offered', async () => {
    const { fake: server, probe } = await setup('a');
    await runProbe(probe);
    expect(server.requests.every((r) => r.headers['x-requested-with'] === 'OpenAPI')).toBe(true);
    const accept = (p: string) => server.requests.find((r) => r.path === p)?.headers.accept;
    expect(accept('/api/server/about')).toBe('application/json');
    expect(accept('/api/server/id')).toBe('text/plain');
  });

  it('does not send the session cookie or credentials after a refused login', async () => {
    const { fake: server, probe } = await setup('a');
    await expect(runProbe({ ...probe, password: 'made-up-wrong' })).rejects.toThrow(
      /login refused/,
    );
    expect(server.requests.map(line)).toEqual(['POST /api/users/_login']);
  });

  it('needs both credentials before it connects', async () => {
    const { fake: server, probe } = await setup('a');
    await expect(runProbe({ ...probe, user: '' })).rejects.toThrow(/MIRTH_TEST_USER/);
    await expect(runProbe({ ...probe, password: '' })).rejects.toThrow(/MIRTH_TEST_PASSWORD/);
    expect(server.tlsConnections).toBe(0);
  });
});

describe('probe phase A', () => {
  it('reads the engine with GET only and records one shape file per call', async () => {
    const {
      fake: server,
      probe,
      out,
    } = await setup('a', {
      channels: { [EXISTING]: 'Made-up Clinic ADT' },
    });
    const result = await runProbe(probe);
    expect(server.workRequests.every((r) => r.method === 'GET')).toBe(true);
    expect(server.requests.map(line)).toEqual([
      'POST /api/users/_login',
      'GET /api/server/id',
      'GET /api/server/version',
      'GET /api/server/about',
      'GET /api/system/info',
      'GET /api/system/stats',
      'GET /api/channels/statuses',
      'GET /api/channels/statistics',
      'POST /api/users/_logout',
    ]);
    expect(result.calls.map((c) => c.status)).toEqual([
      200, 200, 200, 200, 200, 200, 200, 200, 204,
    ]);
    expect(readdirSync(out).sort()).toEqual([
      'a01-login.json',
      'a02-server-id.json',
      'a03-server-version.json',
      'a04-server-about.json',
      'a05-system-info.json',
      'a06-system-stats.json',
      'a07-channel-statuses.json',
      'a08-channel-statistics.json',
      'a09-logout.json',
      'summary.md',
    ]);
    // Names and other values from the engine are not in the output; the channel untouched.
    const written = readAll(out);
    for (const value of ['Made-up Clinic ADT', 'Made-up Server Name', 'MadeUpOS', 'Made/Up']) {
      expect(written).not.toContain(value);
    }
    expect(written).toContain('server version: 4.5.2');
    expect(server.channels.get(EXISTING)?.state).toBe('STARTED');
  });
});

describe('probe phase B', () => {
  it('creates, exercises and removes its own channel and names no other channel id', async () => {
    const {
      fake: server,
      probe,
      out,
    } = await setup('b', {
      channels: { [EXISTING]: 'made-up existing channel' },
    });
    const result = await runProbe(probe);

    const create = server.requests.find((r) => r.method === 'POST' && r.path === '/api/channels');
    const probeId = /<id>([^<]+)<\/id>/.exec(create?.body ?? '')?.[1] ?? 'missing';
    expect(create?.body).toContain(`<name>${PROBE_CHANNEL_NAME}</name>`);
    expect(create?.body).toContain('JavaScript Reader');
    expect(create?.body).toContain('JavaScript Writer');
    expect(create?.body).not.toMatch(/TCP|HTTP|File|Database|SMTP|Web Service|Channel Writer/);

    // Every id in every request (path, query, body) is the probe channel id.
    for (const request of server.requests) {
      if (request.path === '/api/users/_login') continue;
      const ids = `${request.path} ${request.query} ${request.body}`.match(UUID) ?? [];
      expect(ids.every((id) => id === probeId)).toBe(true);
    }
    const c = `/api/channels/${probeId}`;
    expect(server.requests.map(line)).toEqual([
      'POST /api/users/_login',
      'GET /api/server/id',
      'GET /api/channels/idsAndNames',
      'POST /api/channels',
      `POST ${c}/_deploy`,
      `GET ${c}/status`,
      `POST ${c}/_pause`,
      `GET ${c}/status`,
      `POST ${c}/_resume`,
      `GET ${c}/status`,
      `POST ${c}/_stop`,
      `GET ${c}/status`,
      `POST ${c}/_start`,
      `GET ${c}/status`,
      `POST ${c}/_deploy`,
      `GET ${c}/status`,
      `POST ${c}/messages`,
      `POST ${c}/messages`,
      `POST ${c}/messages`,
      `GET ${c}/messages`,
      `POST ${c}/_undeploy`,
      `GET ${c}/status`,
      `DELETE ${c}`,
      'GET /api/channels/idsAndNames',
      'POST /api/users/_logout',
    ]);
    const sent = server.requests.filter((r) => r.method === 'POST' && r.path === `${c}/messages`);
    expect(sent.map((r) => r.body)).toEqual([...PROBE_MESSAGES]);
    const search = server.requests.find((r) => r.method === 'GET' && r.path === `${c}/messages`);
    expect(search?.query).toBe('includeContent=false&offset=0&limit=20');

    // The channel is gone, the existing one untouched.
    expect([...server.channels.keys()]).toEqual([EXISTING]);
    expect(server.channels.get(EXISTING)).toEqual({
      name: 'made-up existing channel',
      state: 'STARTED',
      messages: [],
    });
    expect(result.notes).toContain('probe channel removed: its id is no longer listed');
    expect(result.notes.join('\n')).toMatch(/connector statuses present: yes \(5 of 5/);
    expect(result.notes.join('\n')).toMatch(
      /metadata map present: field in 5 of 5 .* filled \(not null\) in 0/,
    );
    const written = readAll(out);
    expect(written).not.toContain('made-up existing channel');
    expect(written).not.toContain('Made-up Connector');
    expect(written).not.toContain('FIVO-PROBE');
  });

  it('completes when the Mirth user has the same name as the probe channel', async () => {
    // The user name is treated as a secret, so no output text may repeat the channel name.
    const { fake: server, probe, out } = await setup('b', { user: PROBE_CHANNEL_NAME });
    await runProbe(probe);
    expect(server.channels.size).toBe(0);
    expect(readAll(out)).not.toContain(PROBE_CHANNEL_NAME);
  });

  it('refuses to start when a channel with the probe name exists, and changes nothing', async () => {
    const { fake: server, probe } = await setup('b', {
      channels: { [EXISTING]: PROBE_CHANNEL_NAME },
    });
    await expect(runProbe(probe)).rejects.toThrow(/already exists/);
    expect(server.requests.map(line)).toEqual([
      'POST /api/users/_login',
      'GET /api/server/id',
      'GET /api/channels/idsAndNames',
      'POST /api/users/_logout',
    ]);
    expect(server.channels.get(EXISTING)?.state).toBe('STARTED');
  });

  it('deletes the channel and logs out when a step fails part-way', async () => {
    const {
      fake: server,
      probe,
      out,
    } = await setup('b', {
      failOn: (r) => (r.path.endsWith('/_pause') ? 500 : undefined),
    });
    await expect(runProbe(probe)).rejects.toThrow(/pause: unexpected HTTP 500/);
    expect(server.channels.size).toBe(0);
    const tail = server.requests.slice(-5).map((r) => `${r.method} ${r.path.replace(UUID, 'ID')}`);
    expect(tail).toEqual([
      'POST /api/channels/ID/_undeploy',
      'GET /api/channels/ID/status',
      'DELETE /api/channels/ID',
      'GET /api/channels/idsAndNames',
      'POST /api/users/_logout',
    ]);
    const summary = readFileSync(path.join(out, 'summary.md'), 'utf8');
    expect(summary).toContain('FAILED');
    expect(summary).toContain('probe channel removed');
  });

  it('reports loudly when the channel could not be deleted', async () => {
    const { fake: server, probe } = await setup('b', {
      failOn: (r) => (r.method === 'DELETE' ? 500 : undefined),
    });
    await expect(runProbe(probe)).rejects.toThrow(/could not delete the probe channel/);
    expect(server.requests.at(-1)?.path).toBe('/api/users/_logout');
  });
});

describe('credentials', () => {
  it('never appear in output files, thrown errors or CLI output', async () => {
    const user = 'made-up-probe-user';
    const password = 'made-up pass&word=%41';
    const leak = (text: string): boolean =>
      [
        user,
        password,
        encodeURIComponent(password),
        new URLSearchParams({ p: password }).toString().slice(2),
      ].some((secret) => text.includes(secret));

    // 1. A normal run against an engine that echoes the credentials back as values.
    const echo = `${user} ${password}`;
    const ok = await setup('b', { user, password, echo });
    await runProbe(ok.probe);
    expect(leak(readAll(ok.out))).toBe(false);
    // The credentials went out once, in the login body, and nowhere else.
    for (const request of ok.fake.requests) {
      const sent = `${request.path}?${request.query} ${JSON.stringify(request.headers)} ${request.body}`;
      expect(leak(sent)).toBe(request.path === '/api/users/_login');
    }
    await ok.fake.close();

    // 2. Failures of every kind: the error text and the files stay clean.
    const cases: FakeMirthOptions[] = [
      { user, password, echo, failOn: (r) => (r.path === '/api/server/about' ? 500 : undefined) },
      { user, password, echo, failOn: (r) => (r.path === '/api/users/_login' ? 500 : undefined) },
      { user, password, echo, echoAsKey: user },
      { user, password, echo, echoAsKey: password },
      { user: 'someone-else', password: 'something-else', echo },
    ];
    for (const options of cases) {
      const failed = await setup('a', options);
      const thrown = await runProbe({ ...failed.probe, user, password }).then(
        () => '',
        (e: unknown) => `${(e as Error).message}
${(e as Error).stack}
${JSON.stringify(e)}`,
      );
      expect(leak(thrown)).toBe(false);
      expect(leak(readAll(failed.out))).toBe(false);

      const printed: string[] = [];
      const { fake: server, out } = failed;
      await main(
        ['--phase', 'a', '--target', server.url, '--fingerprint', server.fingerprint].concat([
          '--server-id',
          server.serverId,
          '--out',
          out,
        ]),
        { MIRTH_TEST_USER: user, MIRTH_TEST_PASSWORD: password },
        (text) => printed.push(text),
      );
      expect(printed.join('')).toMatch(/probe (failed|phase a completed)/);
      expect(leak(printed.join(''))).toBe(false);
      expect(leak(readAll(failed.out))).toBe(false);
      await failed.fake.close();
    }
  });
});
