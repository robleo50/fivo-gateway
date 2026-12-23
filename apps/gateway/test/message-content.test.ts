/**
 * M20 U7a: the content reads on the gateway, `read.message_content` and
 * `read.message_attachment`, and the content search of `read.message_list`. The engine answers
 * are made up (packages/engine-connector/test/fixtures/message-content, Mirth 4.0.1 and 4.5.2
 * shapes, no engine read). Content is relayed: it is in the result for the hub and in no log
 * line, never on the gateway's disk, and never sent for an agent.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { RuntimeAllowList } from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import {
  CONTENT_LIMITS,
  ENGINE_READS,
  PERSON_ONLY_READS,
  makeEnvelope,
  readEntry,
  readResultSchemas,
} from '@fivo/protocol';
import type { EngineConfig, Payload, ReadCommand } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import { CONTENT_NOT_DELIVERED, diskCopyOf, holdsContent } from '../src/backups';
import { CommandRunner } from '../src/commands';
import type { Logger } from '../src/log';
import { ReadRunner } from '../src/reads';
import { StateDir } from '../src/state';

const CH = '11111111-2222-4333-8444-555555555555';
const VERSIONS = ['4.0.1', '4.5.2'] as const;
/** Content of the fixtures that must never reach a log line. */
const CONTENT_MARKS =
  /FAKE-CTRL-0001|FAKE-SOURCE-VALUE|FAKE-PROCESSING-ERROR|FAKE-ATTACHMENT|RkFLRS1BVFRBQ0hNRU5U|made-up-att/;

const fixture = (version: string) =>
  JSON.parse(
    fs.readFileSync(
      path.resolve(
        import.meta.dirname,
        `../../../packages/engine-connector/test/fixtures/message-content/mirth-${version}.json`,
      ),
      'utf8',
    ),
  ) as { calls: Record<string, { status: number; body: unknown }> };

function fakeSession(version: string, sensitive: string[], override?: Record<string, string>) {
  const allowList = new RuntimeAllowList({ sensitiveReads: () => sensitive });
  const calls: { id: string; spec: RequestSpec }[] = [];
  const answers = fixture(version).calls;
  const session = {
    async call(spec: RequestSpec) {
      const entry = allowList.check(spec);
      calls.push({ id: entry.id, spec });
      const replaced = override?.[entry.id];
      if (replaced !== undefined) return { call: entry, status: 200, body: replaced };
      const found = answers[entry.id];
      if (found === undefined) return { call: entry, status: 404, body: '' };
      return { call: entry, status: found.status, body: JSON.stringify(found.body) };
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

const engine = (sensitive: string[] = ['server_log', 'message_content']) =>
  ({
    engine_id: 'engine-1',
    kind: 'mirth',
    base_url: 'https://engine.example.test:8443',
    fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
    server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
    poll_interval_s: 60,
    controls_enabled: false,
    agent_control_level: 'operate',
    sensitive_reads: sensitive,
    credentials: null,
  }) as EngineConfig;

async function read(
  version: string,
  command: ReadCommand,
  args: Record<string, unknown>,
  override?: Record<string, string>,
) {
  const { session, calls } = fakeSession(version, ['message_content'], override);
  const { log, lines } = memoryLog();
  const runner = new ReadRunner({ session: () => session, log, now: () => 1765400000000 });
  const outcome = await runner.run('engine-1', command, args);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
  return { outcome, calls, lines, data: outcome.data as Record<string, any> };
}

describe('content reads: registration and checks', () => {
  it('both are sensitive (message_content) and need the message_content release; the attachment read has no MCP tool', () => {
    for (const command of ['read.message_content', 'read.message_attachment'] as const) {
      expect(readEntry(command)).toMatchObject({
        sensitive: 'message_content',
        minGatewayFeature: 'message_content',
        tier: 2,
      });
    }
    // M20 U8c: read.server_settings is the other read with no MCP tool; it is not content.
    expect(PERSON_ONLY_READS.map((entry) => entry.command)).toEqual([
      'read.message_attachment',
      'read.server_settings',
      // M20 U8c: one engine alert, for admins and analysts; not content either.
      'read.engine_alert',
    ]);
    expect(ENGINE_READS.some((entry) => entry.command === 'read.message_attachment')).toBe(false);
  });

  it('refused unless the engine’s config turns content on, and always refused for an agent or the system', () => {
    const runner = new ReadRunner({ session: () => undefined, log: memoryLog().log });
    const content = { channel_id: CH, message_id: 42 };
    const attachment = { channel_id: CH, message_id: 42, attachment_id: 'made-up-att-1' };
    const search = { channel_id: CH, text_search: 'FAKE-TERM' };
    for (const [command, args] of [
      ['read.message_content', content],
      ['read.message_attachment', attachment],
      ['read.message_list', search],
    ] as const) {
      expect(runner.check(engine(['server_log']), command, args)).toBe('read_not_enabled');
      expect(runner.check(engine(), command, args)).toBeUndefined();
      expect(runner.check(engine(), command, args, 'agent')).toBe('read_not_enabled');
      expect(runner.check(engine(), command, args, 'system')).toBe('read_not_enabled');
    }
    // The plain list stays open to agents and on engines without content.
    expect(runner.check(engine([]), 'read.message_list', { channel_id: CH })).toBeUndefined();
    expect(
      runner.check(engine([]), 'read.message_list', { channel_id: CH }, 'agent'),
    ).toBeUndefined();
    expect(
      runner.check(engine(), 'read.message_attachment', { ...attachment, attachment_id: '../x' }),
    ).toBe('bad_args');
  });
});

describe.each(VERSIONS)('content reads on made-up Mirth %s answers', (version) => {
  it('read.message_content passes the strict result schema; its log line names the read, engine, channel and message only', async () => {
    const { outcome, data, lines } = await read(version, 'read.message_content', {
      channel_id: CH,
      message_id: 42,
    });
    expect(outcome.status).toBe('ok');
    expect(readResultSchemas['read.message_content'].safeParse(data).success).toBe(true);
    expect(data.connectors).toHaveLength(2);
    expect(data.connectors[1].stages).toHaveLength(7);
    expect(data.attachments.map((a: { id: string }) => a.id)).toEqual([
      'made-up-att-1',
      'made-up-att-2',
    ]);
    expect(lines.map((line) => JSON.parse(line))).toEqual([
      {
        level: 'info',
        event: 'read.message_content',
        engine_id: 'engine-1',
        channel_id: CH,
        message_id: 42,
      },
    ]);
    for (const line of lines) expect(line).not.toMatch(CONTENT_MARKS);
  });

  it('read.message_attachment returns the bytes; the log line holds no attachment id, type or byte', async () => {
    const { outcome, data, lines } = await read(version, 'read.message_attachment', {
      channel_id: CH,
      message_id: 42,
      attachment_id: 'made-up-att-1',
    });
    expect(outcome.status).toBe('ok');
    expect(readResultSchemas['read.message_attachment'].safeParse(data).success).toBe(true);
    expect(Buffer.from(data.content_base64, 'base64').toString()).toContain(
      'FAKE-ATTACHMENT-BYTES',
    );
    for (const line of lines) expect(line).not.toMatch(CONTENT_MARKS);
  });

  it('the size cap: a message or attachment over CONTENT_LIMITS is content_too_large, whole or nothing', async () => {
    const big = 'F'.repeat(CONTENT_LIMITS.maxResultBytes + 10);
    const message = fixture(version).calls['read-message-content']?.body as {
      message: { connectorMessages: { entry: unknown } };
    };
    type Entries = {
      connectorMessage: { raw: { content: string } };
    }[];
    const huge = structuredClone(message);
    (huge.message.connectorMessages.entry as Entries)[0]!.connectorMessage.raw.content = big;
    const content = await read(
      version,
      'read.message_content',
      { channel_id: CH, message_id: 42 },
      { 'read-message-content': JSON.stringify(huge) },
    );
    expect(content.outcome).toEqual({ status: 'failed', reason: 'content_too_large' });
    const bytes = Buffer.from(big).toString('base64');
    const attachment = await read(
      version,
      'read.message_attachment',
      { channel_id: CH, message_id: 42, attachment_id: 'made-up-att-1' },
      {
        'read-message-attachment': JSON.stringify({
          attachment: { id: 'made-up-att-1', content: bytes },
        }),
      },
    );
    expect(attachment.outcome).toEqual({ status: 'failed', reason: 'content_too_large' });
    // An engine answer over the answer limit is the same code.
    const over = await read(
      version,
      'read.message_content',
      { channel_id: CH, message_id: 42 },
      { 'read-message-content': 'x'.repeat(CONTENT_LIMITS.maxAnswerBytes + 1) },
    );
    expect(over.outcome).toEqual({ status: 'failed', reason: 'content_too_large' });
  });

  it('read.message_list with a content search: the search call, metadata only', async () => {
    const { outcome, calls, data, lines } = await read(version, 'read.message_list', {
      channel_id: CH,
      text_search: 'FAKE-TERM',
    });
    expect(outcome.status).toBe('ok');
    expect(calls.map((c) => c.id)).toEqual(['read-message-search']);
    expect(JSON.stringify(data)).not.toContain('FAKE-SEARCH-HIT-CONTENT');
    for (const line of lines) expect(line).not.toContain('FAKE-TERM');
  });
});

describe('content never waits on the gateway’s disk', () => {
  it('diskCopyOf keeps a failure with no data in place of a content answer', async () => {
    for (const command of ['read.message_content', 'read.message_attachment'] as const) {
      const { data } = await read('4.5.2', command, {
        channel_id: CH,
        message_id: 42,
        ...(command === 'read.message_attachment' ? { attachment_id: 'made-up-att-1' } : {}),
      });
      expect(holdsContent(data)).toBe(true);
      const envelope = makeEnvelope(
        'result',
        { command_id: 'cmd-1', status: 'ok', data, at: 1 },
        1,
      );
      const stub = diskCopyOf(envelope);
      expect(stub.payload).toEqual({
        command_id: 'cmd-1',
        status: 'failed',
        reason: CONTENT_NOT_DELIVERED,
        at: 1,
      });
      expect(JSON.stringify(stub)).not.toMatch(CONTENT_MARKS);
    }
    // A metadata list is not content: it may wait on disk as before.
    const list = await read('4.5.2', 'read.message_list', {
      channel_id: CH,
      text_search: 'FAKE-TERM',
    });
    expect(holdsContent(list.data)).toBe(false);
  });
});

describe('through the command runner', () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  it('a person’s content read answers; an agent’s is refused before any engine call; no log line holds content', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-content-'));
    dirs.push(dir);
    const keys = generateSigningKeyPair();
    const { session, calls } = fakeSession('4.5.2', ['message_content']);
    const { log, lines } = memoryLog();
    const results: Payload<'result'>[] = [];
    const config = engine();
    const runner = new CommandRunner({
      orgId: 'org-1',
      gatewayId: 'gw-1',
      commandKey: keys.publicKey,
      state: new StateDir(dir),
      engine: (id) => (id === config.engine_id ? config : undefined),
      session: () => session,
      hubNow: () => 1765400000000,
      progress: () => undefined,
      result: (payload) => results.push(payload),
      readStatus: async () => ({}),
      afterControl: () => undefined,
      reads: new ReadRunner({ session: () => session, log, now: () => 1765400000000 }),
      log,
    });
    const send = (id: string, issuedBy?: 'agent') =>
      runner.handle(
        signBody(
          'command',
          {
            id,
            org_id: 'org-1',
            gateway_id: 'gw-1',
            engine_id: config.engine_id,
            tool: 'read.message_content',
            args: { channel_id: CH, message_id: 42 },
            issued_at: 1765399990000,
            deadline: 1765400060000,
            ...(issuedBy === undefined ? {} : { issued_by: issuedBy }),
          },
          keys.privateKey,
        ),
      );
    await send('cmd-agent', 'agent');
    expect(calls).toHaveLength(0);
    await send('cmd-person');
    expect(results.map((r) => [r.command_id, r.status, r.reason])).toEqual([
      ['cmd-agent', 'refused', 'read_not_enabled'],
      ['cmd-person', 'ok', undefined],
    ]);
    expect(JSON.stringify(results[1]?.data)).toContain('FAKE-CTRL-0001');
    expect(lines.length).toBeGreaterThan(2);
    for (const line of lines) expect(line).not.toMatch(CONTENT_MARKS);
    // Nothing of the content was written under the gateway's state folder.
    const written = fs.readdirSync(dir, { recursive: true }) as string[];
    for (const name of written) {
      const file = path.join(dir, name);
      if (fs.statSync(file).isFile())
        expect(fs.readFileSync(file, 'utf8')).not.toMatch(CONTENT_MARKS);
    }
  });
});
