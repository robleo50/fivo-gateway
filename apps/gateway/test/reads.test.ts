/**
 * M10 AC2a: the 21 live reads on the gateway (22 with M20 U6's message list). Every read runs against a fake engine session
 * whose answers come from the recorded probe shapes where they exist and from the synthetic
 * fixture otherwise (packages/engine-connector/test/fixtures/reads-4.5.2/synthetic.json).
 * Every call passes the real runtime allow-list. Planted fake secrets (all spelled with
 * `FAKE`) must never appear in a result, a log line or the result envelope the hub audits.
 */
import { makeCert } from './helpers/make-cert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  READ_CALLS,
  READ_CATALOGUE,
  READ_NAMES,
  RuntimeAllowList,
  maskMapKey,
} from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import {
  ENGINE_READS,
  MESSAGE_STATUSES,
  READ_COMMANDS,
  READ_LIMITS,
  readResultSchemas,
} from '@fivo/protocol';
import type { EngineConfig, Payload, ReadCommand } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import { CommandRunner } from '../src/commands';
import type { Logger } from '../src/log';
import { ReadRunner, agentControlLevel } from '../src/reads';
import { StateDir } from '../src/state';
import { channelAnswer } from '../../../packages/engine-connector/test/helpers/definition-xml';

const FIXTURES = path.resolve(
  import.meta.dirname,
  '../../../packages/engine-connector/test/fixtures',
);
const SYNTHETIC = JSON.parse(
  fs.readFileSync(path.join(FIXTURES, 'reads-4.5.2/synthetic.json'), 'utf8'),
) as { calls: Record<string, { status: number; body: unknown }> };

/** Calls with a recorded probe shape (test Mirth, 6 Dec 2026). Values in them are fakes. */
const RECORDED: Record<string, string> = {
  'server-id': 'mirth-4.5.2/phase-a/a02-server-id.json',
  'server-version': 'mirth-4.5.2/phase-a/a03-server-version.json',
  'read-server-about': 'mirth-4.5.2/phase-a/a04-server-about.json',
  'read-system-info': 'mirth-4.5.2/phase-a/a05-system-info.json',
  'system-stats': 'mirth-4.5.2/phase-a/a06-system-stats.json',
  'channel-status': 'mirth-4.5.2/phase-b/b06-status-after-deploy.json',
  'read-channel-ids-and-names': 'mirth-4.5.2/phase-b/b03-channel-ids-before.json',
  // The probe's message search (includeContent=false); the error list adds status=ERROR.
  'read-error-messages': 'mirth-4.5.2/phase-b/b20-message-search.json',
  // M20 U6: the message list is the same search with system-field filters.
  'read-message-list': 'mirth-4.5.2/phase-b/b20-message-search.json',
};

function recordedBody(callId: string): string {
  const file = JSON.parse(fs.readFileSync(path.join(FIXTURES, RECORDED[callId] as string), 'utf8'));
  return typeof file.shape === 'string' ? file.shape : JSON.stringify(file.shape);
}

const CH = '11111111-2222-4333-8444-555555555555';
const TPL = '0bbbbbbb-cccc-4ddd-8eee-ffffffffffff';
const PLANTED = /FAKE|RkFLRT/;

interface FakeOptions {
  sensitive?: string[];
  recorded?: boolean;
  override?: Record<string, { status: number; body: string }>;
}

/** A session that answers from fixtures; every request passes the real allow-list. */
function fakeSession(options: FakeOptions = {}) {
  const allowList = new RuntimeAllowList({ sensitiveReads: () => options.sensitive ?? [] });
  const calls: { id: string; accept: string; spec: RequestSpec }[] = [];
  const session = {
    async call(spec: RequestSpec) {
      const entry = allowList.check(spec);
      calls.push({ id: entry.id, accept: entry.accept, spec });
      const override = options.override?.[entry.id];
      if (override !== undefined)
        // M20: a definition is read as XML; an override gives its JSON form.
        return {
          call: entry,
          status: override.status,
          body: entry.accept === 'application/xml' ? channelAnswer(override.body) : override.body,
        };
      if (options.recorded && RECORDED[entry.id] !== undefined) {
        const recorded = recordedBody(entry.id);
        // M20: a channel is read as XML; the fixtures here are its JSON form.
        return {
          call: entry,
          status: 200,
          body: entry.accept === 'application/xml' ? channelAnswer(recorded) : recorded,
        };
      }
      const fixture = SYNTHETIC.calls[entry.id];
      if (fixture === undefined) return { call: entry, status: 404, body: '' };
      const body = typeof fixture.body === 'string' ? fixture.body : JSON.stringify(fixture.body);
      return {
        call: entry,
        status: fixture.status,
        body: entry.accept === 'application/xml' ? channelAnswer(body) : body,
      };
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

const ENGINE: EngineConfig = {
  engine_id: 'engine-1',
  kind: 'mirth',
  base_url: 'https://engine.example.test:8443',
  fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
  server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  poll_interval_s: 60,
  controls_enabled: false,
  agent_control_level: 'off',
  credentials: null,
};
const atLevel = (level: string, sensitive?: ('server_log' | 'message_content')[]) =>
  ({
    ...ENGINE,
    agent_control_level: level,
    ...(sensitive ? { sensitive_reads: sensitive } : {}),
  }) as EngineConfig;

/** One call of each read, with its arguments. */
const RUNS: [ReadCommand, Record<string, unknown>][] = [
  ['read.server_details', {}],
  ['read.engine_inventory', {}],
  ['read.channel_details', { channel_id: CH }],
  ['read.channel_code', { channel_id: CH, script: 'transformer_step', meta_data_id: 0, step: 0 }],
  ['read.code_templates', {}],
  ['read.code_template', { code_template_id: TPL }],
  ['read.global_scripts', {}],
  ['read.configuration_map', {}],
  ['read.engine_events', { limit: 2 }],
  ['read.connection_logs', {}],
  ['read.server_log', {}],
  ['read.engine_alerts', {}],
  ['read.extensions', {}],
  ['read.pruner_status', {}],
  ['read.certificates', {}],
  ['read.message_counts', { channel_id: CH, from: 1765300000000, to: 1765400000000 }],
  ['read.error_messages', { channel_id: CH }],
  ['read.global_map', {}],
  ['read.channel_map', { channel_id: CH }],
  ['read.analyze_channel', { channel_id: CH }],
  ['read.message_content', { channel_id: CH, message_id: 9 }],
  ['read.message_list', { channel_id: CH }],
];

async function read(
  command: ReadCommand,
  args: Record<string, unknown>,
  options: FakeOptions = { sensitive: ['server_log', 'message_content'] },
) {
  const { session, calls } = fakeSession(options);
  const { log, lines } = memoryLog();
  const runner = new ReadRunner({ session: () => session, log, now: () => 1765400000000 });
  const outcome = await runner.run('engine-1', command, args);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
  return { outcome, calls, lines, data: outcome.data as Record<string, any> };
}

describe('the read catalogue', () => {
  it('names the same 36 reads in the protocol and in the connector (31 MCP tools, fivo_message_lineage of M32 R1c among them; M20 U7a adds read.message_attachment and M20 U8c read.server_settings and read.engine_alert, which have none)', () => {
    // M30 L3 adds read.engine_database (the engine's own database, no engine session); M30 L4a
    // adds read.message_view and read.message_trace. Each has an MCP tool. M30 L6 adds the four
    // read.database_* (a database beside the engine), of which
    // read.database_structure and read.database_count have a tool; test and screen are a person's.
    expect(READ_COMMANDS).toHaveLength(36);
    expect([...READ_COMMANDS].sort()).toEqual([...READ_NAMES].sort());
    expect(ENGINE_READS.map((entry) => entry.tool)).toHaveLength(31);
    expect(new Set(ENGINE_READS.map((entry) => entry.tool)).size).toBe(31);
    // M20 U3a: read.channel_definition has its own tests (channel-definition.test.ts); M20 U7a:
    // read.message_attachment has its own (message-content.test.ts).
    expect(
      [
        ...RUNS.map(([command]) => command),
        'read.channel_definition',
        'read.message_attachment',
        // M20 U8c: its own tests (server-settings.test.ts).
        'read.server_settings',
        // M20 U8c: its own tests (engine-alerts.test.ts).
        'read.engine_alert',
        // M32 R1: its own tests (plugin.test.ts).
        'read.message_lineage',
        // M30 L4a: their own tests (safe-view-reads.test.ts).
        'read.message_view',
        'read.message_trace',
        // M38 C0b: their own tests (connector-settings.test.ts).
        'read.connector_settings',
        'read.document_template',
        // M30 L3: the engine's own database, no engine session (engine-database tests).
        'read.engine_database',
        // M30 L6: their own tests (supporting-databases.test.ts).
        'read.database_test',
        'read.database_structure',
        'read.database_screen',
        'read.database_count',
      ].sort(),
    ).toEqual([...READ_COMMANDS].sort());
  });
});

describe('each read, from fixtures', () => {
  it.each(RUNS)(
    '%s answers from named fields only, with nothing planted',
    async (command, args) => {
      const { outcome, calls, lines, data } = await read(command, args);
      expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
      expect(readResultSchemas[command].safeParse(data).success).toBe(true);
      const allowed = new Set(READ_CATALOGUE[command].map((key) => READ_CALLS[key].id));
      for (const call of calls) expect(allowed.has(call.id), call.id).toBe(true);
      const text = JSON.stringify(data);
      if (command === 'read.message_content') {
        expect(text).toContain('FAKE-MSG-CONTENT');
        expect(text).not.toContain('FAKE-SOURCE-MAP');
      } else {
        expect(text).not.toMatch(PLANTED);
      }
      for (const line of lines) expect(line).not.toMatch(PLANTED);
    },
  );

  it.each(
    RUNS.filter(([command]) =>
      READ_CATALOGUE[command].some((key) => RECORDED[READ_CALLS[key].id] !== undefined),
    ),
  )('%s parses the recorded shapes of the test Mirth', async (command, args) => {
    const { outcome } = await read(command, args, {
      sensitive: ['server_log', 'message_content'],
      recorded: true,
    });
    expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
  });

  it('server details: facts, no SMTP login, no keys, no properties', async () => {
    const { data } = await read('read.server_details', {});
    expect(data.version).toBe('4.5.2');
    expect(data.build_date).toBe('2024-07-11');
    expect(data.status).toBe('running');
    expect(data.time_zone).toBe('America/New_York');
    expect(data.server_time).toBe(1765400000000);
    expect(data.os).toEqual({ name: 'Linux', version: '6.8', arch: 'amd64' });
    expect(data.database).toEqual({ type: 'PostgreSQL', version: '16.4' });
    expect(data.settings).toEqual({
      queue_buffer_size: 1000,
      clear_global_map: true,
      auto_logoff: false,
      smtp_configured: true,
    });
    expect(data.encryption.algorithm).toBe('AES');
    expect(JSON.stringify(data)).not.toMatch(/smtp\.example|secretKey|"properties"|smtp_user/i);
  });

  it('inventory: groups, tags, pruning, dependencies, ports', async () => {
    const { data } = await read('read.engine_inventory', {});
    const [first, second] = data.channels;
    expect(first).toMatchObject({
      channel_id: CH,
      name: 'Lab feed in',
      group: 'Lab feeds',
      tags: ['inbound'],
      enabled: true,
      pruning: { metadata_days: 30, content_days: 7, archive: false },
    });
    expect(second).toMatchObject({ enabled: false, depends_on: [CH], group: null });
    expect(data.ports_in_use).toEqual([{ channel_id: CH, port: 6661 }]);
    expect(data.groups).toEqual([
      { id: '0aaaaaaa-1bbb-4ccc-8ddd-2eeeeeeeeeee', name: 'Lab feeds', channel_count: 1 },
    ]);
  });

  it('channel details: the definition parsed into the details shape', async () => {
    const { data } = await read('read.channel_details', { channel_id: CH });
    expect(data).toMatchObject({
      channel_id: CH,
      revision: 7,
      enabled: true,
      initial_state: 'STARTED',
      state: 'STARTED',
      scripts_set: { deploy: true, undeploy: false, preprocessor: true, postprocessor: false },
      counters: { received: 10, filtered: 0, sent: 8, errored: 2, queued: 1 },
      metadata_columns: [
        { name: 'SOURCE', type: 'STRING' },
        { name: 'TYPE', type: 'STRING' },
      ],
    });
    expect(data.description).toContain('***masked***');
    expect(data.source).toMatchObject({
      meta_data_id: 0,
      type: 'tcp_listener',
      host: '0.0.0.0',
      port: 6661,
      queue: null,
      inbound_data_type: 'HL7V2',
    });
    expect(data.source.transformer.map((step: { name: string }) => step.name)).toEqual([
      'Set creds',
      'Call partner',
      'Map id',
    ]);
    expect(data.source.transformer[2]).toMatchObject({ type: 'mapper_step', enabled: false });
    expect(data.source.filter).toEqual([
      { index: 0, name: 'Only results', type: 'rule_builder_rule', enabled: true },
    ]);
    const [partner, database, plain, script] = data.destinations;
    expect(partner).toMatchObject({
      name: 'To partner',
      type: 'http_sender',
      host: 'partner.example.test',
      port: 8443,
      path: '/api/results',
      tls: true,
      queue: { enabled: true, retry_count: 3, retry_interval_ms: 10000, threads: 1, rotate: false },
      counters: { state: 'STOPPED', sent: 8, errored: 2, queued: 1 },
    });
    expect(partner.response_transformer).toHaveLength(1);
    expect(database).toMatchObject({ enabled: false, type: 'database_writer' });
    expect(database.host).toContain('***masked***');
    expect(plain).toMatchObject({ host: 'legacy.example.test', tls: false });
    expect(script).toMatchObject({ has_script: true, type: 'javascript_writer' });
    expect(data.masked).toBeGreaterThanOrEqual(3);
    // No user or password field; a password inside a URL is masked.
    expect(JSON.stringify(data)).not.toMatch(/"user(name)?"|"password"|fake-user|password=[^*]/i);
  });

  it('channel code: one script at a time, masked; a missing step is not_found', async () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ script: 'transformer_step', meta_data_id: 0, step: 0 }, 'Set creds'],
      [{ script: 'transformer_step', meta_data_id: 0, step: 1 }, 'Call partner'],
      [{ script: 'response_transformer_step', meta_data_id: 1, step: 0 }, 'Read reply'],
      [{ script: 'connector_script', meta_data_id: 4 }, 'Script writer'],
      [{ script: 'deploy' }, ''],
    ];
    for (const [args, name] of cases) {
      const { outcome, data } = await read('read.channel_code', { channel_id: CH, ...args });
      expect(outcome.status).toBe('ok');
      if (name !== '') expect(data.name).toBe(name);
      expect(data.code).toContain('***masked***');
      expect(data.masked).toBeGreaterThan(0);
    }
    const filter = await read('read.channel_code', {
      channel_id: CH,
      script: 'filter_rule',
      meta_data_id: 0,
      step: 0,
    });
    expect(filter.data.code).toBe("msg['TYPE'] = EQUALS");
    const missing = await read('read.channel_code', {
      channel_id: CH,
      script: 'transformer_step',
      meta_data_id: 0,
      step: 9,
    });
    expect(missing.outcome).toEqual({ status: 'failed', reason: 'not_found' });
  });

  it('templates, global scripts, configuration map', async () => {
    const list = (await read('read.code_templates', {})).data;
    expect(list.libraries[0]).toMatchObject({ template_ids: [TPL], enabled_channel_ids: [CH] });
    expect(list.templates[0]).toMatchObject({ id: TPL, name: 'lookupToken', type: 'FUNCTION' });
    expect(JSON.stringify(list)).not.toContain('function');
    const one = (await read('read.code_template', { code_template_id: TPL })).data;
    expect(one.code).toContain("var token = '***masked***'");
    const scripts = (await read('read.global_scripts', {})).data;
    expect(scripts.scripts.map((s: { name: string }) => s.name)).toEqual([
      'deploy',
      'undeploy',
      'preprocessor',
      'postprocessor',
    ]);
    const config = (await read('read.configuration_map', {})).data;
    expect(config.entries).toEqual([
      {
        key: 'partner.password',
        comment: 'rotate yearly; old password=***masked***',
        value_set: true,
      },
      { key: 'partner.host', comment: null, value_set: true },
      { key: 'unused.key', comment: null, value_set: false },
    ]);
  });

  it('events: paged by event id, no attributes, odd channel ids dropped', async () => {
    const { data, calls } = await read('read.engine_events', { limit: 2, before_event_id: 106 });
    expect(calls[0]?.spec.query).toEqual({ offset: '0', limit: '2', maxEventId: '105' });
    expect(data.events.map((e: { id: number }) => e.id)).toEqual([105, 104]);
    expect(data.events[0].channel_id).toBe(CH);
    expect(data.events[1].channel_id).toBeNull();
    expect(data).toMatchObject({ total: 105, next_before_event_id: 104 });
  });

  it('connection logs, server log, alerts, extensions, pruner, certificates', async () => {
    const logs = (await read('read.connection_logs', { after_log_id: 40, limit: 10 })).data;
    expect(logs.logs).toHaveLength(2);
    expect(logs.states).toEqual([{ channel_id: CH, meta_data_id: 0, state: 'Connected' }]);
    expect(logs.next_after_log_id).toBe(42);
    const oneChannel = await read('read.connection_logs', { channel_id: CH });
    expect(oneChannel.calls[0]?.id).toBe('read-channel-connection-logs');
    const serverLog = (await read('read.server_log', { limit: 5 })).data;
    expect(serverLog.lines[0]).toMatchObject({
      id: 7,
      level: 'ERROR',
      message: expect.stringContaining('***masked***'),
    });
    expect(serverLog.masked).toBe(1);
    const alerts = (await read('read.engine_alerts', {})).data;
    expect(alerts.alerts[0]).toMatchObject({
      name: 'Lab feed errors',
      trigger: 'default_trigger',
      channel_count: 1,
      error_types: ['ANY'],
      action_types: ['Email'],
      alerted_count: 4,
    });
    const extensions = (await read('read.extensions', {})).data;
    expect(extensions.plugins).toHaveLength(2);
    expect(extensions.connectors[0]).toMatchObject({ name: 'HTTP Sender', version: '4.5.2' });
    const pruner = (await read('read.pruner_status', {})).data;
    expect(pruner).toEqual({
      running: false,
      current_state: 'Not running',
      last_run: '2026-12-09 02:00',
      next_run: '2026-12-11 02:00',
    });
    // The synthetic plugin answer holds fake PEM bodies: nothing parses, nothing is listed.
    const certs = (await read('read.certificates', {})).data;
    expect(certs).toEqual({
      installed: true,
      unparsed: 2,
      unmatched_channels: 0,
      certificates: [],
    });
    const none = await read(
      'read.certificates',
      {},
      {
        override: {
          'read-tls-local-certificates': { status: 404, body: '' },
          'read-tls-trusted-certificates': { status: 404, body: '' },
        },
      },
    );
    expect(none.data).toEqual({
      installed: false,
      unparsed: 0,
      unmatched_channels: 0,
      certificates: [],
    });
  });

  it('certificates: the plugin PEM is parsed on the gateway; the PEM and the key stay there', async () => {
    const root = makeCert({ cn: 'Fivo Test Root', ca: true });
    const leaf = makeCert({
      cn: 'engine.example.test',
      issuer: root,
      dns: ['engine.example.test'],
    });
    const names = {
      status: 200,
      body: JSON.stringify({ map: { entry: [{ string: [CH, 'Lab feed in'] }] } }),
    };
    const { data, calls, lines, outcome } = await read(
      'read.certificates',
      {},
      {
        override: {
          'read-channel-ids-and-names': names,
          'read-tls-local-certificates': {
            status: 200,
            body: JSON.stringify({
              list: {
                localCertificate: {
                  alias: 'engine',
                  certificate: leaf.pem,
                  key: leaf.keyPem,
                  channelsInUse: { string: ['Lab feed in', 'Gone channel'] },
                },
              },
            }),
          },
          'read-tls-trusted-certificates': {
            status: 200,
            body: JSON.stringify({
              list: { trustedCertificate: { alias: 'root', certificate: root.pem } },
            }),
          },
        },
      },
    );
    expect(outcome.status).toBe('ok');
    expect(calls.map((call) => call.id).sort()).toEqual([
      'read-channel-ids-and-names',
      'read-tls-local-certificates',
      'read-tls-trusted-certificates',
    ]);
    expect(data).toMatchObject({ installed: true, unparsed: 0, unmatched_channels: 1 });
    expect(data.certificates).toHaveLength(2);
    expect(data.certificates[0]).toMatchObject({
      store: 'local',
      alias: 'engine',
      subject: 'CN=engine.example.test,O=Fivo Test',
      issuer: 'CN=Fivo Test Root,O=Fivo Test',
      san_dns: ['engine.example.test'],
      key_algorithm: 'rsa',
      key_size: 2048,
      signature_algorithm: 'SHA256withRSA',
      self_signed: false,
      is_ca: false,
      has_private_key: true,
      channel_ids: [CH],
    });
    expect(data.certificates[0].fingerprint_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(data.certificates[1]).toMatchObject({
      store: 'trusted',
      alias: 'root',
      self_signed: true,
      is_ca: true,
      has_private_key: false,
    });
    const text = JSON.stringify([outcome, lines]);
    for (const planted of [
      'BEGIN',
      'PRIVATE KEY',
      leaf.pem.split('\n')[1],
      leaf.keyPem.split('\n')[1],
    ]) {
      expect(text).not.toContain(planted);
    }
  });

  it('message counts, the error list, maps, analysis, content', async () => {
    const counts = await read('read.message_counts', { channel_id: CH, from: 1765300000000 });
    expect(counts.data.total).toBe(12);
    expect(Object.keys(counts.data.by_status)).toEqual([...MESSAGE_STATUSES]);
    expect(counts.calls.map((c) => c.spec.query?.startDate)).toContain(
      '2025-12-09T17:06:40.000+0000',
    );
    const errors = (await read('read.error_messages', { channel_id: CH, limit: 5 })).data;
    expect(errors.messages).toEqual([
      {
        message_id: 9,
        received_at: 1765390000100,
        meta_data_id: 1,
        connector: 'To partner',
        status: 'ERROR',
        error_classes: ['processing', 'response'],
      },
    ]);
    expect(errors.next_offset).toBeNull();
    const map = (await read('read.global_map', {})).data;
    expect(map.keys).toEqual([
      { key: 'lastRun', value_type: 'number', length: 13 },
      { key: 'partnerKey', value_type: 'text', length: 21 },
      { key: 'ready', value_type: 'boolean', length: 4 },
    ]);
    const analysis = (await read('read.analyze_channel', { channel_id: CH })).data;
    const codes = analysis.findings.map(
      (f: { code: string; meta_data_id: number | null }) => `${f.code}:${f.meta_data_id ?? '-'}`,
    );
    expect(codes).toEqual(
      expect.arrayContaining([
        'errors_present:-',
        'queue_depth:1',
        'destination_not_started:1',
        'destination_disabled:2',
        'external_without_tls:3',
      ]),
    );
    expect(codes).not.toContain('no_recent_traffic:-');
    const content = (await read('read.message_content', { channel_id: CH, message_id: 9 })).data;
    // M20 U7a: every connector message, its stored stages by name.
    expect(content.connectors[0].stages.map((p: { stage: string }) => p.stage)).toEqual([
      'raw',
      'encoded',
    ]);
  });

  it('map keys (AC2b): identifiers and credential-shaped pieces are masked on the gateway', async () => {
    // Made-up keys of the kind a channel writes: a record number, an order with a date, an
    // inline login, a password pair; and keys that must stay as they are.
    const keys = [
      'MRN_1234567',
      'order:20261210-00042',
      'jdbc:oracle:thin:FAKEUSER/FAKE-MAPKEY-PW@db.example.test',
      'password=FAKE-KEY-PAIR-PW',
      'lastRun',
      'retry_1234',
    ];
    const body =
      '<map>' +
      keys.map((key) => `<entry><string>${key}</string><string>x</string></entry>`).join('') +
      '</map>';
    for (const command of ['read.global_map', 'read.channel_map'] as const) {
      const { data, lines } = await read(
        command,
        command === 'read.channel_map' ? { channel_id: CH } : {},
        {
          override: {
            [command === 'read.global_map' ? 'read-global-map' : 'read-channel-map']: {
              status: 200,
              body,
            },
          },
        },
      );
      const got = (data.keys as { key: string }[]).map((entry) => entry.key);
      expect(got).toEqual([
        'MRN_***masked***',
        'order:***masked***-***masked***',
        'jdbc:oracle:thin:***masked***@db.example.test',
        'password=***masked***',
        'lastRun',
        'retry_1234',
      ]);
      const text = JSON.stringify(data);
      expect(text).not.toMatch(PLANTED);
      for (const key of got) expect(key).not.toMatch(/\d{5,}/);
      for (const line of lines) expect(line).not.toMatch(PLANTED);
    }
    expect(maskMapKey('a'.repeat(300))).toHaveLength(255);
  });

  it('M22 O1: both map reads ask for XML; types and lengths only; an unreadable answer is an error', async () => {
    const value = 'FAKE-PLANTED-MAP-VALUE';
    const body =
      '<map>' +
      `<entry><string>plain</string><string>${value}</string></entry>` +
      '<entry><string>count</string><string>7</string></entry>' +
      '<entry><string>flag</string><boolean>true</boolean></entry>' +
      '<entry><string>none</string><null/></entry>' +
      `<entry><string>nested</string><linked-hash-map><entry><string>inner</string><string>${value}</string></entry></linked-hash-map></entry>` +
      '</map>';
    for (const command of ['read.global_map', 'read.channel_map'] as const) {
      const id = command === 'read.global_map' ? 'read-global-map' : 'read-channel-map';
      const args = command === 'read.channel_map' ? { channel_id: CH } : {};
      const answer = (text: string) => ({ override: { [id]: { status: 200, body: text } } });
      const { data, lines, calls, outcome } = await read(command, args, answer(body));
      expect(calls.map((c) => `${c.id} ${c.accept}`)).toEqual([`${id} application/xml`]);
      expect(data.keys).toEqual([
        { key: 'plain', value_type: 'text', length: value.length },
        { key: 'count', value_type: 'number', length: 1 },
        { key: 'flag', value_type: 'boolean', length: 4 },
        { key: 'none', value_type: 'empty', length: 0 },
        { key: 'nested', value_type: 'xml', length: expect.any(Number) },
      ]);
      expect(JSON.stringify(data)).not.toContain(value);
      expect(JSON.stringify(outcome)).not.toContain(value);
      for (const line of lines) expect(line).not.toContain(value);

      expect((await read(command, args, answer('<map/>'))).data.keys).toEqual([]);
      for (const unreadable of ['', 'FAKE text', '<map><entry><string>k</string></entry></map>']) {
        const failed = await read(command, args, answer(unreadable));
        expect(failed.outcome, unreadable).toEqual({ status: 'failed', reason: 'bad_answer' });
        for (const line of failed.lines) expect(line).not.toMatch(PLANTED);
      }
    }
    expect(maskMapKey('12345')).toBe('***masked***');
    expect(maskMapKey('1234')).toBe('1234');
  });
});

describe('refusals and limits', () => {
  const runner = new ReadRunner({ session: () => undefined, log: memoryLog().log });

  it('refuses every read at agent level off, or with no level in the config', () => {
    for (const [command, args] of RUNS) {
      expect(runner.check(ENGINE, command, args)).toBe('agent_control_off');
      expect(runner.check(atLevel('off'), command, args)).toBe('agent_control_off');
      expect(runner.check(atLevel('admin'), command, args)).toBe('agent_control_off');
    }
    expect(agentControlLevel(atLevel('operate'))).toBe('operate');
    expect(runner.check(atLevel('operate'), 'read.server_details', {})).toBeUndefined();
  });

  it('refuses the server log and message content unless the engine enables them', () => {
    expect(runner.check(atLevel('full'), 'read.server_log', {})).toBe('read_not_enabled');
    const content = { channel_id: CH, message_id: 9 };
    expect(runner.check(atLevel('full'), 'read.message_content', content)).toBe('read_not_enabled');
    expect(runner.check(atLevel('full', ['server_log']), 'read.message_content', content)).toBe(
      'read_not_enabled',
    );
    expect(runner.check(atLevel('operate', ['server_log']), 'read.server_log', {})).toBeUndefined();
  });

  it('refuses bad arguments', () => {
    const engine = atLevel('operate');
    for (const [command, args] of [
      ['read.engine_events', { limit: 101 }],
      ['read.engine_events', { limit: 0 }],
      ['read.engine_events', { attributeSearch: 'x' }],
      ['read.channel_details', { channel_id: 'not-a-uuid' }],
      ['read.channel_details', {}],
      ['read.channel_code', { channel_id: CH, script: 'transformer_step', meta_data_id: 0 }],
      ['read.channel_code', { channel_id: CH, script: 'everything' }],
      ['read.error_messages', { channel_id: CH, offset: 10_001 }],
      ['read.message_counts', { channel_id: CH, from: 5, to: 4 }],
      ['read.server_details', { extra: true }],
    ] as [ReadCommand, Record<string, unknown>][]) {
      expect(runner.check(engine, command, args), `${command} ${JSON.stringify(args)}`).toBe(
        'bad_args',
      );
    }
  });

  it('a read with no session fails engine_not_ready', async () => {
    expect(await runner.run('engine-1', 'read.server_details', {})).toEqual({
      status: 'failed',
      reason: 'engine_not_ready',
    });
  });

  it('an engine answer over the limit fails answer_too_large', async () => {
    const { outcome } = await read(
      'read.configuration_map',
      {},
      {
        override: {
          'read-configuration-map': {
            status: 200,
            body: `{"map":{"entry":"${'x'.repeat(READ_LIMITS.maxAnswerBytes)}"}}`,
          },
        },
      },
    );
    expect(outcome).toEqual({ status: 'failed', reason: 'answer_too_large' });
  });

  it('a result over the limit fails result_too_large', async () => {
    const entry = Array.from({ length: READ_LIMITS.maxItems }, (_, at) => ({
      string: `key-${at}-${'k'.repeat(240)}`,
      'com.mirth.connect.util.ConfigurationProperty': { value: 'v', comment: 'c'.repeat(400) },
    }));
    const { outcome } = await read(
      'read.configuration_map',
      {},
      {
        override: {
          'read-configuration-map': { status: 200, body: JSON.stringify({ map: { entry } }) },
        },
      },
    );
    expect(outcome).toEqual({ status: 'failed', reason: 'result_too_large' });
  });

  it('caps lists and pages', async () => {
    const entry = Array.from({ length: READ_LIMITS.maxItems + 5 }, (_, at) => ({
      string: `k${at}`,
      'com.mirth.connect.util.ConfigurationProperty': { value: '', comment: '' },
    }));
    const config = await read(
      'read.configuration_map',
      {},
      {
        override: {
          'read-configuration-map': { status: 200, body: JSON.stringify({ map: { entry } }) },
        },
      },
    );
    expect(config.data.entries).toHaveLength(READ_LIMITS.maxItems);
    expect(config.data.truncated).toBe(true);
    const event = (id: number) => ({ id, name: 'x', eventTime: { time: 1 } });
    const events = await read(
      'read.engine_events',
      { limit: 100 },
      {
        override: {
          'read-events': {
            status: 200,
            body: JSON.stringify({
              list: { event: Array.from({ length: 150 }, (_, at) => event(500 - at)) },
            }),
          },
        },
      },
    );
    expect(events.data.events).toHaveLength(100);
    expect(events.data.next_before_event_id).toBe(401);
    const longCode = 'x'.repeat(READ_LIMITS.maxCodeChars + 10);
    const template = await read(
      'read.code_template',
      { code_template_id: TPL },
      {
        override: {
          'read-code-template': {
            status: 200,
            body: JSON.stringify({
              codeTemplate: { id: TPL, name: 't', properties: { code: longCode } },
            }),
          },
        },
      },
    );
    expect(template.data.code).toHaveLength(READ_LIMITS.maxCodeChars);
    expect(template.data.truncated).toBe(true);
  });

  it('an engine error or a non-JSON answer gives a fixed code, never engine text', async () => {
    const failed = await read(
      'read.extensions',
      {},
      {
        override: { 'read-plugins': { status: 500, body: 'FAKE-ENGINE-STACK-TRACE' } },
      },
    );
    expect(failed.outcome).toEqual({ status: 'failed', reason: 'engine_error' });
    const bad = await read(
      'read.extensions',
      {},
      {
        override: { 'read-plugins': { status: 200, body: 'FAKE not json' } },
      },
    );
    expect(bad.outcome).toEqual({
      status: 'failed',
      reason: 'bad_answer',
      data: { mismatch: [{ path: 'plugins', kind: 'engine_answer_not_readable' }] },
    });
    for (const line of [...failed.lines, ...bad.lines]) expect(line).not.toMatch(PLANTED);
  });
});

describe('through the command runner', () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  function setup(engine: EngineConfig) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-reads-'));
    dirs.push(dir);
    const keys = generateSigningKeyPair();
    const { session, calls } = fakeSession({ sensitive: engine.sensitive_reads ?? [] });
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
    let n = 0;
    const send = (tool: string, args: Record<string, unknown>) =>
      runner.handle(
        signBody(
          'command',
          {
            id: `cmd-${++n}`,
            org_id: 'org-1',
            gateway_id: 'gw-1',
            engine_id: engine.engine_id,
            tool,
            args,
            issued_at: 1765399990000,
            deadline: 1765400060000,
          },
          keys.privateKey,
        ),
      );
    return { send, results, lines, calls };
  }

  it('every read: the result the hub audits and every log line hold nothing planted', async () => {
    const { send, results, lines } = setup(atLevel('operate', ['server_log', 'message_content']));
    for (const [command, args] of RUNS) await send(command, args);
    expect(results).toHaveLength(RUNS.length);
    for (const [at, result] of results.entries()) {
      expect(result.status, RUNS[at]?.[0]).toBe('ok');
      const text = JSON.stringify(result);
      if (RUNS[at]?.[0] === 'read.message_content') expect(text).not.toContain('FAKE-SOURCE-MAP');
      else expect(text).not.toMatch(PLANTED);
    }
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) expect(line).not.toMatch(PLANTED);
  });

  it('at level off: refused before any engine call', async () => {
    const { send, results, calls } = setup(ENGINE);
    await send('read.server_details', {});
    await send('read.channel_details', { channel_id: CH });
    expect(results.map((r) => [r.status, r.reason])).toEqual([
      ['refused', 'agent_control_off'],
      ['refused', 'agent_control_off'],
    ]);
    expect(calls).toHaveLength(0);
  });

  it('an unknown read is not on the allowlist', async () => {
    const { send, results, calls } = setup(atLevel('full'));
    await send('read.users', {});
    await send('read.server_log', {});
    expect(results.map((r) => r.reason)).toEqual(['tool_not_allowed', 'read_not_enabled']);
    expect(calls).toHaveLength(0);
  });
});
