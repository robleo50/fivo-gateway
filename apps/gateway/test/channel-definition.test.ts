/**
 * M20 U3a: `read.channel_definition` on the gateway. The fake engine answers from the made-up
 * fixtures (packages/engine-connector/test/fixtures/channel-definition-4.5.2 and -4.0.1),
 * every call passes the real runtime allow-list, and the read goes through the real command
 * runner. No planted fake secret (`fake-pass-N`, and the `FAKE-` secrets of the M10 synthetic
 * channel) may appear in the answer, in any log line, or in the serialized result frame sent
 * to the hub.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFINITION_MASK as CONNECTOR_MASK,
  DEFINITION_MASKED_PATHS,
  RuntimeAllowList,
} from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import {
  DEFINITION_MASK,
  DEFINITION_READ_LIMITS,
  readResultLimit,
  readResultSchemas,
} from '@fivo/protocol';
import type { EngineConfig, Payload } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import { CommandRunner } from '../src/commands';
import type { Logger } from '../src/log';
import { ReadRunner } from '../src/reads';
import { StateDir } from '../src/state';
import { channelAnswer } from '../../../packages/engine-connector/test/helpers/definition-xml';

const FIXTURES = path.resolve(
  import.meta.dirname,
  '../../../packages/engine-connector/test/fixtures',
);
const CH = '11111111-2222-4333-8444-555555555555';
const READ = 'read.channel_definition';

/** The secret values planted in a fixture text (never their surroundings). */
function plantedIn(text: string): string[] {
  const own = text.match(/fake-pass-\d+/g) ?? [];
  // The M10 synthetic channel's secret values (reads-4.5.2/synthetic.json).
  const m10 = [
    'FAKE-SCRIPT-PW-M4T',
    'FAKEBEARERTOKENabcdef123456',
    'FAKE-URL-PW-55',
    'FAKE-QUERY-TOKEN-1',
    'FAKE-CONNECTOR-PW-7Q2',
    'FAKE-RESPONSE-SECRET-8',
    'FAKE-JDBC-PW-9',
    'FAKE-DB-PW-2',
    'FAKE-JS-WRITER-KEY-1',
    'FAKE-DEPLOY-KEY-77',
    'FAKE-DESC-KEY-4',
    'FAKE-INBOUND-TEMPLATE',
  ].filter((value) => text.includes(value));
  return [...new Set([...own, ...m10])];
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
function fixture(version: string, file = 'channel.json'): Record<string, any> {
  return JSON.parse(
    fs.readFileSync(path.join(FIXTURES, `channel-definition-${version}`, file), 'utf8'),
  );
}

/** Every channel the tests read: the fixture, and the fixture with each other receiver. */
function channels(version: string): [string, string][] {
  const channel = fixture(version);
  const receivers = fixture(version, 'receivers.json');
  const out: [string, string][] = [
    [`${version} HTTP Listener + all dispatchers`, JSON.stringify(channel)],
  ];
  for (const [cls, props] of Object.entries(receivers)) {
    const copy = structuredClone(channel);
    copy.channel.sourceConnector.properties = { '@class': cls, ...(props as object) };
    out.push([`${version} ${cls.split('.').pop()}`, JSON.stringify(copy)]);
  }
  return out;
}

const M10_CHANNEL = (() => {
  const synthetic = JSON.parse(
    fs.readFileSync(path.join(FIXTURES, 'reads-4.5.2/synthetic.json'), 'utf8'),
  ) as { calls: Record<string, { body: unknown }> };
  return JSON.stringify(synthetic.calls['read-channel']?.body);
})();

function fakeSession(body: string, version: string) {
  const allowList = new RuntimeAllowList({ sensitiveReads: () => [] });
  const calls: string[] = [];
  const session = {
    async call(spec: RequestSpec) {
      const entry = allowList.check(spec);
      calls.push(entry.id);
      if (entry.id === 'server-version') return { call: entry, status: 200, body: version };
      // M20: a channel is read as XML; the fixtures here are its JSON form.
      if (entry.id === 'read-channel')
        return { call: entry, status: 200, body: channelAnswer(body) };
      return { call: entry, status: 404, body: '' };
    },
  };
  return { session: session as unknown as EngineSession, calls };
}

function memoryLog() {
  const lines: string[] = [];
  const write = (level: string) => (event: string, fields?: Record<string, unknown>) =>
    lines.push(JSON.stringify({ level, event, ...fields }));
  const log: Logger = { info: write('info'), warn: write('warn'), error: write('error') };
  return { log, lines };
}

const ENGINE = {
  engine_id: 'engine-1',
  kind: 'mirth',
  base_url: 'https://engine.example.test:8443',
  fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
  server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  poll_interval_s: 60,
  controls_enabled: false,
  agent_control_level: 'operate',
  credentials: null,
} as EngineConfig;

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

/** One signed read through the real command runner; the result frame as the hub gets it. */
async function throughRunner(body: string, version: string, engine: EngineConfig = ENGINE) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-definition-'));
  dirs.push(dir);
  const keys = generateSigningKeyPair();
  const { session, calls } = fakeSession(body, version);
  const { log, lines } = memoryLog();
  const results: Payload<'result'>[] = [];
  const runner = new CommandRunner({
    orgId: 'org-1',
    gatewayId: 'gw-1',
    commandKey: keys.publicKey,
    state: new StateDir(dir),
    engine: (id) => (id === engine.engine_id ? engine : undefined),
    session: () => session,
    hubNow: () => 1765400000000,
    progress: () => undefined,
    result: (payload) => results.push(payload),
    readStatus: async () => ({}),
    afterControl: () => undefined,
    reads: new ReadRunner({ session: () => session, log, now: () => 1765400000000 }),
    log,
  });
  await runner.handle(
    signBody(
      'command',
      {
        id: 'cmd-1',
        org_id: 'org-1',
        gateway_id: 'gw-1',
        engine_id: engine.engine_id,
        tool: READ,
        args: { channel_id: CH },
        issued_at: 1765399990000,
        deadline: 1765400060000,
      },
      keys.privateKey,
    ),
  );
  const [result] = results;
  return { result: result as Payload<'result'>, frame: JSON.stringify(result), lines, calls };
}

describe('read.channel_definition on the gateway (M20 U3a)', () => {
  it('the gateway and the connector use the same mask word', () => {
    expect(CONNECTOR_MASK).toBe(DEFINITION_MASK);
    expect(readResultLimit(READ)).toBe(DEFINITION_READ_LIMITS.maxResultBytes);
  });

  it('the masked-path list names every core connector type', () => {
    const types = Object.keys(DEFINITION_MASKED_PATHS).map((cls) => cls.split('.').pop());
    process.stdout.write(`masked paths: ${JSON.stringify(DEFINITION_MASKED_PATHS)}
`);
    expect(types.length).toBe(20);
  });

  for (const version of ['4.5.2', '4.0.1']) {
    for (const [name, body] of channels(version)) {
      it(`${name}: no planted secret in the answer, a log line or the frame to the hub`, async () => {
        const secrets = plantedIn(body);
        expect(secrets.length).toBeGreaterThan(0);
        const { result, frame, lines, calls } = await throughRunner(body, version);
        expect(result.status, frame.slice(0, 200)).toBe('ok');
        expect(readResultSchemas[READ].safeParse(result.data).success).toBe(true);
        for (const secret of secrets) {
          expect(frame.includes(secret), `${secret} in the frame`).toBe(false);
          expect(String(result.data?.definition).includes(secret)).toBe(false);
          for (const line of lines) expect(line.includes(secret), `${secret} in a log`).toBe(false);
        }
        expect(calls).toEqual(['server-version', 'read-channel']);
      });
    }

    it(`${version}: the answer, and the one log line (id, revision, size, count only)`, async () => {
      const { result, lines } = await throughRunner(JSON.stringify(fixture(version)), version);
      const data = result.data as Record<string, number | string>;
      expect(data.revision).toBe(
        (fixture(version) as { channel: { revision: number } }).channel.revision,
      );
      expect(data.engineVersion).toBe(version);
      expect(data.sizeBytes).toBe(Buffer.byteLength(String(data.definition), 'utf8'));
      const logged = lines.map((line) => JSON.parse(line)).filter((l) => l.event === READ);
      expect(logged).toEqual([
        {
          level: 'info',
          event: READ,
          channel_id: CH,
          revision: data.revision,
          size_bytes: data.sizeBytes,
          masked_fields: data.maskedFields,
        },
      ]);
      process.stdout
        .write(`gateway ${version}: revision=${data.revision} maskedFields=${data.maskedFields} sizeBytes=${data.sizeBytes} engineVersion=${data.engineVersion}
`);
    });
  }

  it('the M10 synthetic channel: none of its planted secrets leaves the gateway', async () => {
    const secrets = plantedIn(M10_CHANNEL);
    expect(secrets.length).toBe(12);
    const { result, frame, lines } = await throughRunner(M10_CHANNEL, '4.5.2');
    expect(result.status).toBe('ok');
    for (const secret of secrets) {
      expect(frame.includes(secret), secret).toBe(false);
      for (const line of lines) expect(line.includes(secret)).toBe(false);
    }
  });

  it('a definition over the backup limit is refused definition_too_large, nothing sent', async () => {
    const big = fixture('4.5.2');
    big.channel.description = 'x'.repeat(DEFINITION_READ_LIMITS.maxDefinitionBytes);
    const { result, frame, lines } = await throughRunner(JSON.stringify(big), '4.5.2');
    expect(result).toMatchObject({ status: 'failed', reason: 'definition_too_large' });
    expect(frame.length).toBeLessThan(1000);
    expect(lines.some((line) => line.includes('definition_too_large'))).toBe(true);
    process.stdout
      .write(`size cap: ${JSON.stringify({ status: result.status, reason: result.reason })}
`);
  });

  it('at agent control level off: refused before any engine call', async () => {
    const off = { ...ENGINE, agent_control_level: 'off' } as EngineConfig;
    const { result, calls } = await throughRunner(JSON.stringify(fixture('4.5.2')), '4.5.2', off);
    expect(result).toMatchObject({ status: 'refused', reason: 'agent_control_off' });
    expect(calls).toEqual([]);
  });
});
