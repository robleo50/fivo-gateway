/**
 * M20 U6: the read `read.message_list` on the gateway. One page of a channel's messages,
 * metadata only. The engine answer (made up, in the shape of the recorded b20 message search)
 * carries planted content, planted custom metadata values and planted error text, as an engine
 * that ignored `includeContent=false` might send. None of it may reach the answer, a log line
 * or the result frame sent to the hub (searched as serialized text).
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { READ_CALLS, RuntimeAllowList } from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import {
  ENGINE_READS,
  MESSAGE_LIST_FIELDS,
  makeEnvelope,
  readEntry,
  readResultSchemas,
} from '@fivo/protocol';
import type { EngineConfig, Payload, ReadCommand } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import { CommandRunner } from '../src/commands';
import type { Logger } from '../src/log';
import { ReadRunner } from '../src/reads';
import { StateDir } from '../src/state';

const SYNTHETIC = JSON.parse(
  fs.readFileSync(
    path.resolve(
      import.meta.dirname,
      '../../../packages/engine-connector/test/fixtures/reads-4.5.2/synthetic.json',
    ),
    'utf8',
  ),
) as { calls: Record<string, { status: number; body: unknown }> };
const ANSWER = SYNTHETIC.calls['read-message-list'] as { status: number; body: unknown };

const CH = '11111111-2222-4333-8444-555555555555';
const COMMAND: ReadCommand = 'read.message_list';

/** Every planted string of the fixture, by kind. Each must be absent everywhere. */
const PLANTED: Record<string, string[]> = {
  content: [
    'FAKE-LIST-RAW-CONTENT',
    'FAKE-LIST-TRANSFORMED-CONTENT',
    'FAKE-LIST-ENCODED-CONTENT',
    'FAKE-LIST-SENT-CONTENT',
    'FAKE-LIST-RESPONSE-CONTENT',
    'FAKE-LIST-SOURCE-MAP',
    'FAKE-LIST-CHANNEL-MAP',
    'FAKE-LIST-CONNECTOR-MAP',
    'FAKE-LIST-RESPONSE-MAP',
    'FAKE-LIST-ATTACHMENT-ID',
    // base64 of "FAKE-LIST-ATTACHMENT", as an attachment body
    'RkFLRS1MSVNULUFUVEFDSE1FTlQ=',
  ],
  'custom metadata value': [
    'FAKE-LIST-METADATA-NAME',
    'FAKE-LIST-METADATA-MRN',
    'FAKE-LIST-METADATA-SOURCE',
    'FAKE-LIST-METADATA-VALUE',
    // the custom column names too: they say what a customer keeps
    'PATIENT_NAME',
    'MRN',
  ],
  'error text': [
    'FAKE-LIST-ERROR-TEXT',
    'connection refused',
    'FAKE-LIST-PROCESSING-ERROR',
    'FAKE-LIST-POSTPROCESSOR-ERROR',
    'FAKE-LIST-RESPONSE-ERROR',
    'FAKE-LIST-RESPONSE-ERROR-TEXT',
  ],
  'unknown status': ['FAKE-LIST-STATUS'],
};
const ALL_PLANTED = Object.values(PLANTED).flat();

function fakeSession(override?: { status: number; body: string }) {
  const allowList = new RuntimeAllowList({ sensitiveReads: () => [] });
  const calls: { id: string; spec: RequestSpec }[] = [];
  const session = {
    async call(spec: RequestSpec) {
      const entry = allowList.check(spec);
      calls.push({ id: entry.id, spec });
      if (override !== undefined) return { call: entry, ...override };
      return { call: entry, status: ANSWER.status, body: JSON.stringify(ANSWER.body) };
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

async function read(args: Record<string, unknown>, override?: { status: number; body: string }) {
  const { session, calls } = fakeSession(override);
  const { log, lines } = memoryLog();
  const runner = new ReadRunner({ session: () => session, log, now: () => 1765400000000 });
  const outcome = await runner.run('engine-1', COMMAND, args);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
  return { outcome, calls, lines, data: outcome.data as Record<string, any> };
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

/** A made-up page of `n` bare messages, newest first. */
const page = (n: number, top = 500) =>
  JSON.stringify({
    list: {
      message: Array.from({ length: n }, (_, at) => ({
        messageId: top - at,
        serverId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        receivedDate: { time: 1765390000000 + at },
        processed: true,
        connectorMessages: {
          entry: { int: 0, connectorMessage: { metaDataId: 0, status: 'SENT' } },
        },
      })),
    },
  });

describe('read.message_list: registration', () => {
  it('is tier 0, not sensitive, the MCP tool fivo_list_messages, and needs the message_list release', () => {
    const entry = readEntry(COMMAND);
    expect(entry).toEqual({
      tool: 'fivo_list_messages',
      command: 'read.message_list',
      tier: 0,
      minGatewayFeature: 'message_list',
    });
    expect(entry.sensitive).toBeUndefined();
    expect(ENGINE_READS.filter((e) => e.command === COMMAND)).toHaveLength(1);
    // The gateway's own check: allowed at any level above off with no sensitive read on.
    const runner = new ReadRunner({ session: () => undefined, log: memoryLog().log });
    expect(runner.check(ENGINE, COMMAND, { channel_id: CH })).toBeUndefined();
    expect(READ_CALLS.messageList.sensitive).toBeUndefined();
  });
});

describe('read.message_list: the answer', () => {
  it('keeps the named fields only, newest first, connectors by id', async () => {
    const { outcome, data } = await read({ channel_id: CH });
    expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
    expect(readResultSchemas[COMMAND].safeParse(data).success).toBe(true);
    expect(Object.keys(data).sort()).toEqual(['hasMore', 'limit', 'messages', 'offset']);
    expect(data).toMatchObject({ limit: 50, offset: 0, hasMore: false });
    for (const message of data.messages) {
      expect(Object.keys(message).sort()).toEqual([...MESSAGE_LIST_FIELDS.message].sort());
      for (const connector of message.connectors) {
        expect(Object.keys(connector).sort()).toEqual([...MESSAGE_LIST_FIELDS.connector].sort());
      }
    }
    expect(data.messages).toEqual([
      {
        message_id: 12,
        server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        received_at: 1765390200000,
        processed: true,
        connectors: [
          {
            meta_data_id: 0,
            connector: 'Source',
            status: 'TRANSFORMED',
            error: false,
            error_classes: [],
            send_attempts: 0,
            received_at: 1765390200000,
            sent_at: null,
          },
          {
            meta_data_id: 1,
            connector: 'To made-up system',
            status: 'SENT',
            error: false,
            error_classes: [],
            send_attempts: 1,
            received_at: 1765390200100,
            sent_at: 1765390200200,
          },
        ],
      },
      {
        message_id: 11,
        server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        received_at: 1765390100000,
        processed: true,
        connectors: [
          {
            meta_data_id: 0,
            connector: 'Source',
            status: 'TRANSFORMED',
            error: false,
            error_classes: [],
            send_attempts: 0,
            received_at: 1765390100000,
            sent_at: null,
          },
          {
            meta_data_id: 1,
            connector: 'To made-up system',
            status: 'ERROR',
            error: true,
            error_classes: ['processing', 'response'],
            send_attempts: 3,
            received_at: 1765390100100,
            sent_at: 1765390100400,
          },
        ],
      },
      {
        message_id: 10,
        server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        received_at: 1765390000000,
        processed: false,
        // A status Mirth does not have is dropped (null), never passed on.
        connectors: [
          {
            meta_data_id: 0,
            connector: 'Source',
            status: null,
            error: false,
            error_classes: [],
            send_attempts: null,
            received_at: 1765390000000,
            sent_at: null,
          },
        ],
      },
    ]);
  });

  it('the error flag comes from the error code alone when the status is not ERROR', async () => {
    const body = JSON.stringify({
      list: {
        message: {
          messageId: 7,
          connectorMessages: {
            entry: {
              int: 0,
              connectorMessage: { metaDataId: 0, status: 'TRANSFORMED', errorCode: 2 },
            },
          },
        },
      },
    });
    const { data } = await read({ channel_id: CH }, { status: 200, body });
    expect(data.messages[0].connectors[0]).toMatchObject({ status: 'TRANSFORMED', error: true });
  });

  it('an empty answer is an empty page; an engine error is a fixed code', async () => {
    const empty = await read({ channel_id: CH }, { status: 200, body: '{"list":null}' });
    expect(empty.data).toEqual({ messages: [], limit: 50, offset: 0, hasMore: false });
    const failed = await read(
      { channel_id: CH },
      { status: 500, body: 'FAKE-LIST-ERROR-TEXT stack trace' },
    );
    expect(failed.outcome).toEqual({ status: 'failed', reason: 'engine_error' });
    for (const line of failed.lines) expect(line).not.toContain('FAKE');
  });
});

describe('read.message_list: the boundary (content, custom metadata, error text)', () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  it('no planted string reaches the answer, a log line or the hub frame', async () => {
    // 1. The answer, as the read runner builds it.
    const direct = await read({ channel_id: CH });
    expect(direct.outcome.status).toBe('ok');
    // 2. Through the command runner, as the hub's signed command arrives; the result is
    //    wrapped in the envelope the link sends, and that frame is searched as text.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-message-list-'));
    dirs.push(dir);
    const keys = generateSigningKeyPair();
    const { session } = fakeSession();
    const { log, lines } = memoryLog();
    const results: Payload<'result'>[] = [];
    const runner = new CommandRunner({
      orgId: 'org-1',
      gatewayId: 'gw-1',
      commandKey: keys.publicKey,
      state: new StateDir(dir),
      engine: (id) => (id === ENGINE.engine_id ? ENGINE : undefined),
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
          id: 'cmd-list-1',
          org_id: 'org-1',
          gateway_id: 'gw-1',
          engine_id: ENGINE.engine_id,
          tool: COMMAND,
          args: { channel_id: CH, limit: 10 },
          issued_at: 1765399990000,
          deadline: 1765400060000,
          issued_by: 'agent',
        },
        keys.privateKey,
      ),
    );
    expect(results).toHaveLength(1);
    expect(results[0]?.status).toBe('ok');
    const frame = JSON.stringify(makeEnvelope('result', results[0] as Payload<'result'>, 1));
    expect(frame).toContain('"message_id":12');
    const answer = JSON.stringify(direct.data);
    const logs = [...direct.lines, ...lines].join('\n');
    expect(lines.length).toBeGreaterThan(0);
    const report: string[] = [];
    for (const [kind, strings] of Object.entries(PLANTED)) {
      for (const planted of strings) {
        expect(answer, `answer: ${planted}`).not.toContain(planted);
        expect(logs, `logs: ${planted}`).not.toContain(planted);
        expect(frame, `frame: ${planted}`).not.toContain(planted);
        report.push(
          `  ${kind.padEnd(21)} ${planted.padEnd(32)} answer absent, logs absent, frame absent`,
        );
      }
    }
    // Nothing spelled FAKE at all, and no field of the engine's beyond the named ones.
    for (const text of [answer, logs, frame]) expect(text).not.toMatch(/FAKE|RkFLRT/);
    for (const field of [
      'metaDataMap',
      'raw',
      'encoded',
      'sent',
      'response',
      'transformed',
      'processingError',
      'responseError',
      'attachments',
      'sourceMapContent',
      'channelMapContent',
      'connectorMapContent',
      'responseMapContent',
      'channelName',
      'chainId',
    ]) {
      // As a field name: "response" is also the name of a kind of error.
      expect(frame).not.toContain(`"${field}":`);
    }
    process.stdout.write(
      `\nM20 U6 boundary (${ALL_PLANTED.length} planted strings, ${lines.length + direct.lines.length} log lines, frame ${frame.length} bytes):\n${report.join('\n')}\n`,
    );
  });
});

describe('read.message_list: the engine request', () => {
  it('always excludes content and asks for one more than the page', async () => {
    const { calls } = await read({ channel_id: CH });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.id).toBe('read-message-list');
    expect(calls[0]?.spec).toEqual({
      method: 'GET',
      path: `/api/channels/${CH}/messages`,
      query: { includeContent: 'false', offset: '0', limit: '51' },
    });
  });

  it('maps each filter to its Mirth parameter, times in the form Mirth writes', async () => {
    const { calls, outcome } = await read({
      channel_id: CH,
      status: 'SENT',
      meta_data_id: 2,
      received_from: '2026-12-01T00:00:00Z',
      received_to: '2026-12-02T12:30:00.250Z',
      min_message_id: 100,
      max_message_id: 200,
      limit: 25,
      offset: 75,
    });
    expect(outcome.status).toBe('ok');
    expect(calls[0]?.spec.query).toEqual({
      includeContent: 'false',
      offset: '75',
      limit: '26',
      status: 'SENT',
      includedMetaDataId: '2',
      startDate: '2026-12-01T00:00:00.000+0000',
      endDate: '2026-12-02T12:30:00.250+0000',
      minMessageId: '100',
      maxMessageId: '200',
    });
    expect(outcome.data).toMatchObject({ limit: 25, offset: 75 });
  });

  it('a plain ERROR page is the same engine request as the error list (either label passes)', async () => {
    const { calls } = await read({ channel_id: CH, status: 'ERROR' });
    expect(calls[0]?.spec.query).toEqual({
      includeContent: 'false',
      offset: '0',
      limit: '51',
      status: 'ERROR',
    });
    expect(['read-message-list', 'read-error-messages']).toContain(calls[0]?.id);
  });
});

describe('read.message_list: paging', () => {
  it('hasMore when the engine has one more than the page; the extra one is not returned', async () => {
    const more = await read({ channel_id: CH, limit: 3 }, { status: 200, body: page(4) });
    expect(more.data.messages.map((m: { message_id: number }) => m.message_id)).toEqual([
      500, 499, 498,
    ]);
    expect(more.data).toMatchObject({ limit: 3, offset: 0, hasMore: true });
    const last = await read(
      { channel_id: CH, limit: 3, offset: 3 },
      { status: 200, body: page(2, 497) },
    );
    expect(last.data.messages).toHaveLength(2);
    expect(last.data).toMatchObject({ limit: 3, offset: 3, hasMore: false });
    const exact = await read({ channel_id: CH, limit: 3 }, { status: 200, body: page(3) });
    expect(exact.data.hasMore).toBe(false);
  });

  it('the largest page is 100, asked as 101', async () => {
    const full = await read({ channel_id: CH, limit: 100 }, { status: 200, body: page(101) });
    expect(full.calls[0]?.spec.query?.limit).toBe('101');
    expect(full.data.messages).toHaveLength(100);
    expect(full.data.hasMore).toBe(true);
    expect(readResultSchemas[COMMAND].safeParse(full.data).success).toBe(true);
  });
});

describe('read.message_list: arguments', () => {
  const runner = new ReadRunner({ session: () => undefined, log: memoryLog().log });

  it('accepts system-field filters', () => {
    for (const args of [
      { channel_id: CH },
      { channel_id: CH, status: 'QUEUED', limit: 1, offset: 10_000 },
      { channel_id: CH, meta_data_id: 0, min_message_id: 5, max_message_id: 5 },
      {
        channel_id: CH,
        received_from: '2026-12-01T00:00:00Z',
        received_to: '2026-12-01T00:00:01Z',
      },
    ]) {
      expect(runner.check(ENGINE, COMMAND, args), JSON.stringify(args)).toBeUndefined();
    }
  });

  it('refuses any search argument, an unknown status, and out-of-range or reversed values', () => {
    for (const args of [
      {},
      { channel_id: 'not-a-uuid' },
      { channel_id: CH, textSearch: 'x' },
      { channel_id: CH, content: 'x' },
      { channel_id: CH, metadata: { SOURCE: 'x' } },
      { channel_id: CH, meta_data_search: 'x' },
      { channel_id: CH, error_text: 'x' },
      { channel_id: CH, status: 'ALL' },
      { channel_id: CH, status: 'error' },
      { channel_id: CH, meta_data_id: 1000 },
      { channel_id: CH, limit: 0 },
      { channel_id: CH, limit: 101 },
      { channel_id: CH, offset: -1 },
      { channel_id: CH, offset: 10_001 },
      { channel_id: CH, min_message_id: 0 },
      { channel_id: CH, min_message_id: 9, max_message_id: 8 },
      { channel_id: CH, received_from: '2026-12-01' },
      { channel_id: CH, received_from: '2026-12-01T00:00:00+01:00' },
      { channel_id: CH, received_from: '1969-12-31T23:59:59Z' },
      {
        channel_id: CH,
        received_from: '2026-12-02T00:00:00Z',
        received_to: '2026-12-01T00:00:00Z',
      },
      {
        channel_id: CH,
        received_from: '2026-12-01T00:00:00Z',
        received_to: '2026-12-01T00:00:00Z',
      },
    ]) {
      expect(runner.check(ENGINE, COMMAND, args), JSON.stringify(args)).toBe('bad_args');
    }
    // M20 U7a: text_search is a content search field now (its own tests: message-content.test.ts).
    // On an engine without content, any content search field is refused before its value is read.
    for (const args of [
      { channel_id: CH, text_search: 'x' },
      { channel_id: CH, text_search: '' },
      { channel_id: CH, text_search_regex: true },
    ]) {
      expect(runner.check(ENGINE, COMMAND, args), JSON.stringify(args)).toBe('read_not_enabled');
    }
  });
});

describe('read.message_list: the received date of each connector (M20 U8c)', () => {
  const RECORDING = JSON.parse(
    fs.readFileSync(
      path.resolve(
        import.meta.dirname,
        '../../../packages/engine-connector/test/fixtures/mirth-4.5.2/phase-b/b20-message-search.json',
      ),
      'utf8',
    ),
  ) as { shape: unknown };

  it('keeps it from the recorded 4.5.2 answer, on the source and on every destination', async () => {
    // The recording keeps the shape of the engine's answer with every value blanked (a time
    // is 0), so the date of a row is 0 here: present, not null.
    const { outcome, data } = await read(
      { channel_id: CH },
      { status: 200, body: JSON.stringify(RECORDING.shape) },
    );
    expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
    expect(readResultSchemas[COMMAND].safeParse(data).success).toBe(true);
    const rows = data.messages.flatMap((m: { connectors: unknown[] }) => m.connectors);
    expect(rows.length).toBeGreaterThan(1);
    for (const row of rows) {
      expect(Object.keys(row).sort()).toEqual([...MESSAGE_LIST_FIELDS.connector].sort());
      expect(row.received_at).toBe(0);
    }
    process.stdout.write(`\nU8c recorded 4.5.2 destination row: ${JSON.stringify(rows[1])}\n`);
  });

  it('gives each destination its own date, not the message date', async () => {
    const { data } = await read({ channel_id: CH });
    const [source, destination] = data.messages[0].connectors;
    expect(source.received_at).toBe(1765390200000);
    expect(destination.received_at).toBe(1765390200100);
    expect(destination.received_at).not.toBe(data.messages[0].received_at);
  });

  it('accepts an answer without the field (an older gateway) and one with null', async () => {
    const { data } = await read({ channel_id: CH });
    const strip = (keep: (row: Record<string, unknown>) => Record<string, unknown>) => ({
      ...data,
      messages: data.messages.map((m: { connectors: Record<string, unknown>[] }) => ({
        ...m,
        connectors: m.connectors.map(keep),
      })),
    });
    const older = strip((row) =>
      Object.fromEntries(Object.entries(row).filter(([key]) => key !== 'received_at')),
    );
    expect(JSON.stringify(older)).not.toContain('"received_at":17653902001');
    const parsed = readResultSchemas[COMMAND].safeParse(older);
    expect(parsed.success).toBe(true);
    process.stdout.write(
      `
U8c the same kind of row without the field: ${JSON.stringify((parsed.data as typeof data).messages[0].connectors[1])}
`,
    );
    expect(
      readResultSchemas[COMMAND].safeParse(strip((row) => ({ ...row, received_at: null }))).success,
    ).toBe(true);
    // Positive control: the shape is still strict, so any other new field is refused. This
    // is also what a hub from before the field does with `received_at` itself.
    expect(
      readResultSchemas[COMMAND].safeParse(strip((row) => ({ ...row, made_up_field: 1 }))).success,
    ).toBe(false);
    expect(
      readResultSchemas[COMMAND].safeParse(strip((row) => ({ ...row, received_at: 'soon' })))
        .success,
    ).toBe(false);
  });
});

describe('read.message_list: the kind of error of each connector', () => {
  const answerWith = (code: number, status: string) =>
    JSON.stringify({
      list: {
        message: {
          messageId: 7,
          connectorMessages: {
            entry: { int: 1, connectorMessage: { metaDataId: 1, status, errorCode: code } },
          },
        },
      },
    });

  it('names the bits of the error code, and none where the code has none', async () => {
    const cases: [number, string, boolean, string[]][] = [
      [1, 'ERROR', true, ['processing']],
      [2, 'TRANSFORMED', true, ['postprocessor']],
      [4, 'ERROR', true, ['response']],
      [5, 'ERROR', true, ['processing', 'response']],
      [0, 'ERROR', true, []],
      [0, 'SENT', false, []],
    ];
    for (const [code, status, error, kinds] of cases) {
      const { data } = await read(
        { channel_id: CH },
        { status: 200, body: answerWith(code, status) },
      );
      expect(data.messages[0].connectors[0]).toMatchObject({ error, error_classes: kinds });
      expect(readResultSchemas[COMMAND].safeParse(data).success).toBe(true);
    }
  });

  it('accepts an answer without the field (an older gateway) and refuses another name', async () => {
    const { data } = await read({ channel_id: CH }, { status: 200, body: answerWith(1, 'ERROR') });
    const row = data.messages[0].connectors[0] as Record<string, unknown>;
    const withRow = (next: Record<string, unknown>) => ({
      ...data,
      messages: [{ ...data.messages[0], connectors: [next] }],
    });
    const older = Object.fromEntries(Object.entries(row).filter(([k]) => k !== 'error_classes'));
    const parsed = readResultSchemas[COMMAND].safeParse(withRow(older));
    expect(parsed.success).toBe(true);
    process.stdout.write(
      `\nrow with the kind:    ${JSON.stringify(row)}\nrow without the kind: ${JSON.stringify(older)}\n`,
    );
    expect(
      readResultSchemas[COMMAND].safeParse(withRow({ ...row, error_classes: ['made up text'] }))
        .success,
    ).toBe(false);
  });
});
