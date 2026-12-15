/**
 * M11 IS1: the secret and code filter and the facts pass of the gateway
 * (docs/design/m11-inventory-sync.md). Every engine call passes the real runtime allow-list
 * (the fake engine throws otherwise). Planted values spelled `FAKE-is1-` must never appear
 * in a facts frame or a log line.
 */
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AUTH_TYPE_NAMES,
  CODE_NAME_PARTS,
  SECRET_NAME_PARTS,
  channelFacts,
  deniedName,
  filterProperties,
  safeText,
  stripUrl,
} from '@fivo/engine-connector';
import { FACTS_MAX_PARTS, FACTS_PART_CHARS, engineFactsSchema, splitFacts } from '@fivo/protocol';
import { FULL_REFRESH_MS } from '../src/inventory';
import {
  FakeInventoryEngine,
  PLANTED,
  channelId,
  definition,
  inventoryOf,
} from './helpers/fake-inventory-engine';

const ENGINE = '00000000-0000-7000-8000-00000000e001';
const SYNTHETIC = JSON.parse(
  fs.readFileSync(
    path.resolve(
      import.meta.dirname,
      '../../../packages/engine-connector/test/fixtures/reads-4.5.2/synthetic.json',
    ),
    'utf8',
  ),
) as { calls: Record<string, { status: number; body: unknown }> };

describe('the secret and code filter', () => {
  it('prints its deny lists', () => {
    process.stdout.write(
      `\nsecret names: ${SECRET_NAME_PARTS.join(', ')}\ncode and content names: ${CODE_NAME_PARTS.join(', ')}\nkept although they hold "auth": ${AUTH_TYPE_NAMES.join(', ')}\n`,
    );
    expect(SECRET_NAME_PARTS).toContain('password');
    expect(CODE_NAME_PARTS).toContain('script');
  });

  it('drops every name that sounds like a secret, code or content, whatever its case', () => {
    for (const name of [
      'password',
      'Password',
      'passwd',
      'keyStorePass',
      'secretKey',
      'apiToken',
      'privateKey',
      'credentials',
      'useAuthentication',
      'username',
      'userName',
      'user',
      'loginName',
      'keystore',
      'trustStorePath',
      'passphrase',
      'certificate',
      'certContent',
      'script',
      'query',
      'selectSql',
      'template',
      'responseBody',
      'content',
      'messageBytes',
      'header',
      'headers',
      'parameters',
      'connectorMap',
      'entry',
      'attachmentNames',
      '',
    ]) {
      expect(deniedName(name), name).toBe(true);
    }
    for (const name of ['authType', 'authenticationType', 'timeout', 'outputPattern', 'port']) {
      expect(deniedName(name), name).toBe(false);
    }
  });

  it('keeps scalars only, drops long values and strips the user part of a URL', () => {
    const { kept, dropped } = filterProperties({
      '@class': 'made.up.Properties',
      timeout: '10000',
      binary: false,
      retries: 3,
      nothing: null,
      host: `sftp://${PLANTED}user:${PLANTED}pw@files.example.test:22/out?x=${PLANTED}q#frag`,
      password: `${PLANTED}pw`,
      long: 'y'.repeat(1025),
      listed: ['a', 'b'],
      note: `Bearer ${PLANTED}bearertoken12345`,
      nested: { hostChecking: 'ask', apiKey: `${PLANTED}key`, deeper: { level: { down: 1 } } },
      headers: { entry: [{ string: ['X-Thing', `${PLANTED}header`] }] },
      destinationConnectorProperties: { queueEnabled: true },
      sourceConnectorProperties: { processBatch: false },
      pluginProperties: { anything: `${PLANTED}plugin` },
    });
    expect(kept).toEqual([
      { name: 'timeout', value: '10000' },
      { name: 'binary', value: 'false' },
      { name: 'retries', value: '3' },
      { name: 'host', value: 'sftp://files.example.test:22/out' },
      { name: 'nested.hostChecking', value: 'ask' },
    ]);
    // password, long, listed, note (the mask found a bearer token), nested.apiKey,
    // nested.deeper.level (too deep), headers.
    expect(dropped).toBe(7);
    expect(JSON.stringify(kept)).not.toContain(PLANTED);
  });

  it('cleans URLs and masks credential-shaped text', () => {
    expect(stripUrl('https://u:p@h.example.test:8443/a/b?token=x#y')).toBe(
      'https://h.example.test:8443/a/b',
    );
    expect(stripUrl('jdbc:postgresql://db.example.test:5432/fake;password=x')).toBe(
      'jdbc:postgresql://db.example.test:5432/fake',
    );
    expect(stripUrl('not a url')).toBe('not a url');
    expect(safeText(`note password=${PLANTED}pw`, 255)).not.toContain(PLANTED);
    expect(safeText({ any: 1 }, 255)).toBeNull();
  });

  it('gives the facts of a definition with none of the planted values', () => {
    const facts = channelFacts(
      definition({ id: channelId(1), name: 'Made-up feed 1', revision: 3, lastModified: 5 }),
    ) as Record<string, unknown>;
    const text = JSON.stringify(facts);
    expect(text).not.toContain(PLANTED);
    expect(text).not.toContain('logger.info');
    const connectors = facts.connectors as Record<string, unknown>[];
    expect(connectors.map((connector) => connector.meta_data_id)).toEqual([0, 1, 2, 3, 4]);
    expect(connectors[0]).toMatchObject({
      mode: 'SOURCE',
      transport_name: 'TCP Listener',
      host: '0.0.0.0',
      port: 6661,
      response_variable: 'None',
      respond_after_processing: true,
      processing_threads: 1,
      inbound_data_type: 'HL7V2',
      filter_steps: [
        {
          sequence_number: 0,
          name: 'Only results',
          type: 'rule_builder_rule',
          enabled: true,
          operator: 'NONE',
        },
      ],
    });
    expect(connectors[1]).toMatchObject({
      name: 'To file server',
      scheme: 'sftp',
      host: 'files.example.test',
      port: 22,
      path: '/outbound',
      tls: true,
      url: 'sftp://files.example.test:22/outbound',
      queue_enabled: true,
      retry_count: 3,
      thread_count: 2,
      validate_response: true,
    });
    expect(connectors[1]?.properties).toEqual([
      { name: 'scheme', value: 'sftp' },
      { name: 'host', value: 'sftp://files.example.test:22/outbound' },
      { name: 'outputPattern', value: 'result.hl7' },
      { name: 'anonymous', value: 'false' },
      { name: 'timeout', value: '10000' },
      { name: 'binary', value: 'false' },
      { name: 'charsetEncoding', value: 'UTF-8' },
      { name: 'schemeProperties.hostChecking', value: 'ask' },
      { name: 'schemeProperties.knownHostsFile', value: '/opt/known_hosts' },
    ]);
    expect(connectors[2]).toMatchObject({ url: 'jdbc:postgresql://db.example.test:5432/fake' });
    expect(connectors[3]).toMatchObject({
      url: 'https://api.example.test:8443/results',
      tls: true,
      port: 8443,
    });
    expect(connectors[3]?.properties).toContainEqual({
      name: 'authenticationType',
      value: 'Basic',
    });
    expect(connectors[4]?.properties).toEqual([]);
    expect(connectors[1]?.transformer_steps).toEqual([
      {
        sequence_number: 0,
        name: 'Shape reply',
        type: 'java_script_step',
        enabled: true,
        response: false,
      },
      {
        sequence_number: 0,
        name: 'Map status',
        type: 'mapper_step',
        enabled: false,
        response: true,
      },
    ]);
  });
});

describe('the facts pass', () => {
  it('reads every channel on the first pass and sends one checked frame', async () => {
    const engine = new FakeInventoryEngine(2);
    const inventory = inventoryOf(engine, ENGINE);
    const { frames, facts } = await inventory.pass();
    inventory.stop();
    expect(frames).toHaveLength(1);
    expect(engine.detailCalls).toBe(2);
    expect(facts).toBeDefined();
    process.stdout.write(
      `\nfacts frame: ${JSON.stringify(Object.keys(frames[0] ?? {}))}\nfacts (joined parts): ${JSON.stringify(
        Object.fromEntries(
          Object.entries(facts ?? {}).map(([key, value]) => [
            key,
            Array.isArray(value) ? `[${value.length}]` : value === null ? null : typeof value,
          ]),
        ),
      )}\n`,
    );
    expect(facts).toMatchObject({
      engine_id: ENGINE,
      engine: {
        about_version: '4.5.2',
        about_channel_count: 2,
        os_name: 'Linux',
        server_name: 'made-up-engine',
        smtp_host: 'smtp.example.test',
        smtp_port: '587',
        version: '4.5.2',
        time_zone: 'America/New_York',
        server_time: 1_765_400_000_000,
        encryption_algorithm: 'AES/CBC/PKCS5Padding',
        digest_algorithm: 'PBKDF2WithHmacSHA256',
      },
      sample: { cpu_usage_pct: 0.25, disk_total_bytes: 100_000_000_000 },
      groups: [{ name: 'Made-up group', channel_ids: [channelId(1)] }],
      tags: [{ name: 'inbound', background_color: '#0000ffff', channel_ids: [channelId(1)] }],
      libraries: [{ name: 'Shared helpers', enabled_channel_ids: [channelId(1)] }],
      code_templates: [
        {
          name: 'lookupThing',
          type: 'FUNCTION',
          library_id: '2ddddddd-3eee-4fff-8aaa-4bbbbbbbbbbb',
          context_set: ['SOURCE_FILTER_TRANSFORMER'],
        },
      ],
      alerts: [
        {
          name: 'Feed errors',
          trigger_type: 'default_trigger',
          error_event_types: ['ANY'],
          new_channel_destination: true,
        },
      ],
    });
    expect(facts?.channels).toHaveLength(2);
    expect(facts?.channels[0]).toMatchObject({
      channel_id: channelId(1),
      name: 'Made-up feed 1',
      enabled: true,
      modified_by: 1,
      prune_metadata_days: 30,
      group_id: '0aaaaaaa-1bbb-4ccc-8ddd-2eeeeeeeeeee',
    });
    expect(facts?.details.map((detail) => detail.revision)).toEqual([3, 3]);
    expect(facts?.details[0]).toMatchObject({
      message_storage_mode: 'PRODUCTION',
      initial_state: 'STARTED',
      encrypt_message_content: true,
      attachment_type: 'None',
      metadata_columns: [
        { name: 'SOURCE', type: 'STRING', mapping_name: 'mirth_source' },
        { name: 'TYPE', type: 'STRING', mapping_name: 'mirth_type' },
      ],
    });
    // None of the planted values, no code, no names in a log line.
    const sent = JSON.stringify(frames);
    expect(sent).not.toContain(PLANTED);
    expect(sent).not.toContain('logger.info');
    const logged = inventory.logs.join('\n');
    expect(logged).not.toContain(PLANTED);
    expect(logged).not.toContain('Made-up');
    expect(logged).toContain('facts.sent');
    // Only the calls of the list read and the detail read, GETs on the allow-list.
    expect([...new Set(engine.calls)].sort()).toEqual(
      [
        'read-alerts',
        'read-channel',
        'read-channel-groups',
        'read-channel-ids-and-names',
        'read-channel-metadata',
        'read-channel-tags',
        'read-code-template-libraries',
        'read-code-templates',
        'read-server-about',
        'read-server-encryption',
        'read-server-settings',
        'read-server-time',
        'read-server-timezone',
        'read-system-info',
        'server-version',
        'system-stats',
      ].sort(),
    );
  });

  it('makes no detail call for an unchanged channel and exactly one for a changed one', async () => {
    const engine = new FakeInventoryEngine(3);
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    expect(engine.detailCalls).toBe(3);

    const quiet = await inventory.pass();
    expect(engine.detailCalls).toBe(3);
    expect(quiet.facts?.details).toEqual([]);
    expect(quiet.facts?.channels).toHaveLength(3);

    engine.save(channelId(2));
    const changed = await inventory.pass();
    expect(engine.detailCalls).toBe(4);
    expect(changed.facts?.details.map((detail) => [detail.channel_id, detail.revision])).toEqual([
      [channelId(2), 4],
    ]);

    // A channel deleted on the engine is no longer in the complete list.
    engine.channels.delete(channelId(3));
    const fewer = await inventory.pass();
    expect(fewer.facts?.channels.map((channel) => channel.channel_id)).toEqual([
      channelId(1),
      channelId(2),
    ]);
    expect(engine.detailCalls).toBe(4);

    // Told that the hub did not store a pass, the gateway reads every channel again.
    inventory.sync.forget(ENGINE);
    await inventory.pass();
    expect(engine.detailCalls).toBe(6);

    // Once a day every channel is read again, whatever the list says.
    inventory.clock.now += FULL_REFRESH_MS;
    await inventory.pass();
    expect(engine.detailCalls).toBe(8);
    inventory.stop();
  });

  describe('the enabled flag is the engine’s own, never the deploy state', () => {
    // Nothing in the facts pass reads a status or dashboard call, so a channel that is
    // not deployed gives the same flag as a deployed one: the test names both to say so.
    const flags = (facts: { channels: Record<string, unknown>[] } | undefined) =>
      Object.fromEntries((facts?.channels ?? []).map((c) => [c.channel_id, c.enabled]));
    const engineOf = (listMetadata?: 'value-first' | 'none') => {
      const engine = new FakeInventoryEngine(3);
      // 1: disabled and not deployed. 2: disabled, still deployed. 3: enabled.
      for (const [n, enabled] of [
        [1, false],
        [2, false],
        [3, true],
      ] as const) {
        const channel = engine.channels.get(channelId(n));
        if (channel === undefined) throw new Error('fixture');
        channel.enabled = enabled;
        if (listMetadata !== undefined) channel.listMetadata = listMetadata;
      }
      return engine;
    };
    const EXPECTED = { [channelId(1)]: false, [channelId(2)]: false, [channelId(3)]: true };

    it('from the list’s channel metadata', async () => {
      const inventory = inventoryOf(engineOf(), ENGINE);
      expect(flags((await inventory.pass()).facts)).toEqual(EXPECTED);
      expect(flags((await inventory.pass()).facts)).toEqual(EXPECTED);
      inventory.stop();
    });

    it('from an entry whose metadata is written before its key', async () => {
      const inventory = inventoryOf(engineOf('value-first'), ENGINE);
      expect(flags((await inventory.pass()).facts)).toEqual(EXPECTED);
      inventory.stop();
    });

    it('from the definition when the list metadata has no entry, with no extra detail call', async () => {
      const engine = engineOf('none');
      const inventory = inventoryOf(engine, ENGINE);
      expect(flags((await inventory.pass()).facts)).toEqual(EXPECTED);
      expect(engine.detailCalls).toBe(3);
      // A quiet pass reads no definition and still sends the flag it read before.
      expect(flags((await inventory.pass()).facts)).toEqual(EXPECTED);
      expect(engine.detailCalls).toBe(3);
      inventory.stop();
    });

    it('null, never true, when neither the list nor the definition gives a flag', async () => {
      const engine = engineOf('none');
      engine.failing.add('read-channel');
      const inventory = inventoryOf(engine, ENGINE);
      expect(flags((await inventory.pass()).facts)).toEqual({
        [channelId(1)]: null,
        [channelId(2)]: null,
        [channelId(3)]: null,
      });
      inventory.stop();
    });
  });

  it('sends nothing when the channel list cannot be read, and a null list for an optional read', async () => {
    const engine = new FakeInventoryEngine(1);
    const inventory = inventoryOf(engine, ENGINE);
    engine.failing.add('read-channel-ids-and-names');
    expect((await inventory.pass()).frames).toEqual([]);
    expect(inventory.logs.join('\n')).toContain('facts.failed');
    engine.failing.clear();
    // An empty list next to metadata of channels is a shape this reader does not know.
    engine.overrides.set('read-channel-ids-and-names', { unknown: { shape: [] } });
    expect((await inventory.pass()).frames).toEqual([]);
    engine.overrides.clear();

    engine.failing.add('read-alerts');
    engine.failing.add('read-code-templates');
    engine.failing.add('read-server-settings');
    engine.failing.add('read-channel');
    const { facts } = await inventory.pass();
    expect(facts).toMatchObject({
      alerts: null,
      code_templates: null,
      libraries: null,
      engine: null,
    });
    expect(facts?.sample).not.toBeNull();
    expect(facts?.channels).toHaveLength(1);
    expect(facts?.details).toEqual([]);
    // The detail read that failed is tried again on the next pass.
    engine.failing.clear();
    expect((await inventory.pass()).facts?.details).toHaveLength(1);
    inventory.stop();
  });

  it('sends 300 channels with 3 connectors each in parts that join again', async () => {
    const engine = new FakeInventoryEngine(300, 2);
    const inventory = inventoryOf(engine, ENGINE);
    const { frames, facts } = await inventory.pass();
    inventory.stop();
    expect(engine.detailCalls).toBe(300);
    expect(frames.length).toBeGreaterThan(1);
    expect(frames.length).toBeLessThanOrEqual(FACTS_MAX_PARTS);
    frames.forEach((frame, index) => {
      expect(frame).toMatchObject({ engine_id: ENGINE, part: index + 1, parts: frames.length });
      expect(frame.data.length).toBeLessThanOrEqual(FACTS_PART_CHARS);
    });
    expect(facts?.channels).toHaveLength(300);
    expect(facts?.details).toHaveLength(300);
    expect(facts?.details.every((detail) => detail.connectors.length === 3)).toBe(true);
    expect(JSON.stringify(frames)).not.toContain(PLANTED);
    process.stdout.write(
      `\n300 channels x 3 connectors: ${frames.length} parts, ${frames.reduce((sum, frame) => sum + frame.data.length, 0)} characters\n`,
    );
    // The same facts, cut again, give the same parts.
    expect(splitFacts(engineFactsSchema.parse(facts), frames[0]?.pass ?? 0)).toEqual(frames);
  });
});

describe('the facts pass on recorded shapes', () => {
  /** The synthetic Mirth 4.5.2 answers of the read tools (AC2a), by allow-list entry id. */
  function engineFrom(calls: Record<string, { status: number; body: unknown }>) {
    const engine = new FakeInventoryEngine(0);
    for (const [id, call] of Object.entries(calls)) engine.overrides.set(id, call.body);
    return engine;
  }

  it('parses the Mirth 4.5.2 fixture: revision, connectors, group, no planted secret', async () => {
    const engine = engineFrom(SYNTHETIC.calls);
    const inventory = inventoryOf(engine, ENGINE);
    const { frames, facts } = await inventory.pass();
    inventory.stop();
    // The fixture's definition answers for every channel id; both listed channels are read.
    expect(facts?.channels.map((channel) => channel.name)).toEqual(['Lab feed in', 'Results out']);
    expect(facts?.channels[0]).toMatchObject({
      enabled: true,
      last_modified: 1_765_300_000_000,
      prune_metadata_days: 30,
      prune_content_days: 7,
      archive_enabled: false,
      group_id: '0aaaaaaa-1bbb-4ccc-8ddd-2eeeeeeeeeee',
    });
    const detail = facts?.details[0];
    expect(detail).toMatchObject({ revision: 7, initial_state: 'STARTED', next_meta_data_id: 4 });
    expect(detail?.connectors.map((connector) => connector.transport_name)).toEqual([
      'TCP Listener',
      'HTTP Sender',
      'Database Writer',
      'HTTP Sender',
      'JavaScript Writer',
    ]);
    expect(detail?.connectors[1]).toMatchObject({
      host: 'partner.example.test',
      port: 8443,
      tls: true,
      url: 'https://partner.example.test:8443/api/results',
    });
    expect(facts?.engine).toMatchObject({
      server_name: 'fake-test-engine',
      smtp_host: 'smtp.example.test',
    });
    // The fixture plants its own fake secrets (spelled FAKE-). The only FAKE- texts the
    // facts may carry are the two descriptions the inventory keeps by design.
    const found = new Set(JSON.stringify(frames).match(/FAKE[A-Za-z0-9-]*/g) ?? []);
    expect([...found].sort()).toEqual(['FAKE-GROUP-DESCRIPTION', 'FAKE-LIBRARY-DESCRIPTION']);
  });

  it('reads a 4.0.1-shaped answer: fields that version does not send stay null', async () => {
    // Synthetic, not recorded: the 4.5.2 shapes with the fields a newer engine added taken
    // out. The pass must still send, with nulls in their place.
    const NEWER = [
      'userId',
      'pruneErroredMessages',
      'encryptAttachments',
      'encryptCustomMetaData',
      'encryptMessageContent',
      'encryptionFallbackAlgorithm',
      'encryptionBaseAlgorithm',
      'digestFallbackAlgorithm',
      'reattachAttachments',
      'validateResponse',
      'queueBufferSize',
      'dbVersion',
    ];
    const strip = (value: unknown): unknown => {
      if (Array.isArray(value)) return value.map(strip);
      if (typeof value !== 'object' || value === null) return value;
      return Object.fromEntries(
        Object.entries(value)
          .filter(([key]) => !NEWER.includes(key))
          .map(([key, inner]) => [key, strip(inner)]),
      );
    };
    const modern = new FakeInventoryEngine(1);
    const collected: Record<string, { status: number; body: unknown }> = {};
    const first = inventoryOf(modern, ENGINE);
    await first.pass();
    first.stop();
    for (const id of new Set(modern.calls)) {
      const answer = await modern.session.call({
        method: 'GET',
        path:
          id === 'read-channel'
            ? `/api/channels/${channelId(1)}`
            : (CALL_PATHS[id] ?? `/api/unknown/${id}`),
        ...(id === 'read-code-template-libraries'
          ? { query: { includeCodeTemplates: 'false' } }
          : {}),
      } as never);
      let body: unknown = (answer as { body: string }).body;
      try {
        body = strip(JSON.parse(body as string));
      } catch {
        // Plain text answers (version, time zone) stay as they are.
      }
      collected[id] = { status: 200, body };
    }
    const old = engineFrom(collected);
    old.channels.set(channelId(1), { id: channelId(1), name: 'x', revision: 1, lastModified: 1 });
    old.overrides.delete('read-channel');
    old.overrides.set('read-channel', collected['read-channel']?.body);
    const inventory = inventoryOf(old, ENGINE);
    const { facts } = await inventory.pass();
    inventory.stop();
    expect(facts?.channels[0]).toMatchObject({
      modified_by: null,
      prune_errored_messages: null,
      prune_metadata_days: 30,
    });
    expect(facts?.details[0]).toMatchObject({
      revision: 3,
      encrypt_attachments: null,
      encrypt_custom_metadata: null,
      encrypt_message_content: null,
      message_storage_mode: 'PRODUCTION',
    });
    expect(facts?.details[0]?.connectors[1]).toMatchObject({
      validate_response: null,
      reattach_attachments: null,
      queue_buffer_size: null,
      retry_count: 3,
    });
    expect(facts?.engine).toMatchObject({
      encryption_algorithm: 'AES/CBC/PKCS5Padding',
      encryption_fallback_algorithm: null,
      encryption_base_algorithm: null,
      digest_fallback_algorithm: null,
      db_version: null,
      db_name: 'PostgreSQL',
    });
    // M13 CC1: the key length and the two encrypt switches of /server/encryption are facts.
    expect(typeof facts?.engine?.encryption_key_length).toBe('number');
    expect(typeof facts?.engine?.encrypt_export).toBe('boolean');
    expect(typeof facts?.engine?.encrypt_properties).toBe('boolean');
  });
});

/** The path of each list call, for replaying the fake engine's answers. */
const CALL_PATHS: Record<string, string> = {
  'read-channel-ids-and-names': '/api/channels/idsAndNames',
  'read-channel-metadata': '/api/server/channelMetadata',
  'read-channel-groups': '/api/channelgroups',
  'read-channel-tags': '/api/server/channelTags',
  'read-code-template-libraries': '/api/codeTemplateLibraries',
  'read-code-templates': '/api/codeTemplates',
  'read-alerts': '/api/alerts',
  'read-server-about': '/api/server/about',
  'read-system-info': '/api/system/info',
  'read-server-settings': '/api/server/settings',
  'server-version': '/api/server/version',
  'read-server-time': '/api/server/time',
  'read-server-timezone': '/api/server/timezone',
  'read-server-encryption': '/api/server/encryption',
  'system-stats': '/api/system/stats',
};

describe('a channel whose definition read fails', () => {
  const [a, b, c] = [channelId(1), channelId(2), channelId(3)];
  /** The channel ids whose definition was read since `from`. */
  const readSince = (engine: FakeInventoryEngine, from: number) => engine.detailIds.slice(from);

  it('a: a full pass with one failure advances the mark; the next pass reads only the failed and changed channels', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    const first = await inventory.pass();
    expect(engine.detailIds).toEqual([a, b, c]);
    expect(first.facts?.details.map((d) => d.channel_id)).toEqual([a, c]);

    let from = engine.detailIds.length;
    const second = await inventory.pass();
    expect(readSince(engine, from)).toEqual([b]);
    expect(second.facts?.details).toEqual([]);

    engine.save(c);
    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([b, c]);
    inventory.stop();
  });

  it('b: a channel read fine on day one and failing in the next full pass is read again, and no other unchanged one', async () => {
    const engine = new FakeInventoryEngine(3);
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    expect(engine.detailIds).toEqual([a, b, c]);

    // Day two: the change key of b did not move, but its read fails in the full pass.
    engine.failingChannels.add(b);
    inventory.clock.now += FULL_REFRESH_MS;
    let from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([a, b, c]);

    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([b]);
    inventory.stop();
  });

  it('c: a channel that fails on every pass is read on every pass; the others wait for a change or 24 hours', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    for (let n = 0; n < 3; n++) {
      const from = engine.detailIds.length;
      inventory.clock.now += 300_000;
      await inventory.pass();
      expect(readSince(engine, from)).toEqual([b]);
    }
    engine.save(a);
    let from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([a, b]);

    inventory.clock.now += FULL_REFRESH_MS;
    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([a, b, c]);
    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([b]);
    inventory.stop();
  });

  it('d: a full pass whose frames were not sent does not advance the mark; the next pass is full again', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    inventory.link.up = false;
    const down = await inventory.pass();
    expect(down.frames).toEqual([]);
    expect(engine.detailIds).toEqual([a, b, c]);

    inventory.link.up = true;
    const from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([a, b, c]);
    // The frames went out this time: the mark advanced and only b is read.
    const next = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, next)).toEqual([b]);
    inventory.stop();
  });

  it('e: a failed channel that recovers has its details sent once and is then left alone', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    engine.failingChannels.delete(b);

    let from = engine.detailIds.length;
    const recovered = await inventory.pass();
    expect(readSince(engine, from)).toEqual([b]);
    expect(recovered.facts?.details.map((d) => d.channel_id)).toEqual([b]);

    from = engine.detailIds.length;
    const quiet = await inventory.pass();
    expect(readSince(engine, from)).toEqual([]);
    expect(quiet.facts?.details).toEqual([]);
    inventory.stop();
  });
});
