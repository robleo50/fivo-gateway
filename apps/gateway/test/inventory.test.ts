/**
 * M11 IS1: the secret and code filter and the facts pass of the gateway
 * (docs/design/m11-inventory-sync.md). Every engine call passes the real runtime allow-list
 * (the fake engine throws otherwise). Planted values spelled `FAKE-is1-` must never appear
 * in a facts frame or a log line.
 */
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { definitionXmlToJson } from '@fivo/engine-connector';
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
import { FAILED_LOG_MAX, FAILED_RETRY_MS, FULL_REFRESH_MS } from '../src/inventory';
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

  it('M40: keeps each channel’s message limit as last read, with its time; none is not the same as not given', async () => {
    const engine = new FakeInventoryEngine(3);
    const inventory = inventoryOf(engine, ENGINE);
    expect(inventory.sync.pruneLimits(ENGINE)).toBeUndefined();
    engine.channels.get(channelId(2))!.listMetadata = 'none';
    await inventory.pass();
    const read = inventory.sync.pruneLimits(ENGINE);
    inventory.stop();
    expect(read?.at).toBeGreaterThan(0);
    expect(read?.channels.get(channelId(1).toLowerCase())).toEqual({ days: 30, errored: false });
    // The engine gave nothing about this channel: its limit is not known.
    expect(read?.channels.has(channelId(2).toLowerCase())).toBe(false);
    expect(read?.channels.has(channelId(3).toLowerCase())).toBe(true);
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

  it('an engine without a channel sends its facts with an empty list, as Mirth 4.5.2 and OIE 4.7.0 answer', async () => {
    // Found live on 2026-12-22: both answer `{"map":null}` for the names and the metadata.
    const engine = new FakeInventoryEngine(0);
    const inventory = inventoryOf(engine, ENGINE);
    const { facts } = await inventory.pass();
    expect(facts?.channels).toEqual([]);
    expect(facts?.details).toEqual([]);
    expect(facts?.engine).toMatchObject({ about_channel_count: 0 });
    expect(inventory.logs.join('\n')).not.toContain('facts.failed');
    // The rule stays: names that are empty beside metadata of a channel are not believed,
    // nor is an empty list of an engine that counts channels.
    engine.overrides.set('read-channel-metadata', {
      map: { entry: [{ string: channelId(1), channelMetadata: { enabled: true } }] },
    });
    expect((await inventory.pass()).frames).toEqual([]);
    engine.overrides.clear();
    engine.overrides.set('read-server-about', {
      map: { entry: [{ string: 'channelCount', int: 4 }] },
    });
    expect((await inventory.pass()).frames).toEqual([]);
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
        // M20: the channel comes as XML; its JSON form is what the fields are taken out of.
        const text =
          id === 'read-channel' ? definitionXmlToJson(body as string, 4_000_000) : (body as string);
        body = strip(JSON.parse(text));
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

  it('a: a full pass with one failure advances the mark; the next pass reads only the failed channel, the one after only a changed one', async () => {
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

    // b failed twice in a row: it now waits (2026-12-21). The mark still advanced, so only
    // the changed channel is read.
    engine.save(c);
    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([c]);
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

  it('c: a channel that fails on every pass is read on pass 1 and pass 2, then once every 60 minutes; the others wait for a change or 24 hours', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    const passAt = async (advance: number) => {
      inventory.clock.now += advance;
      const from = engine.detailIds.length;
      await inventory.pass();
      return readSince(engine, from);
    };
    expect(await passAt(0)).toEqual([a, b, c]);
    // The quick retry: a passing fault recovers on the next pass.
    expect(await passAt(300_000)).toEqual([b]);
    // Eleven more five-minute passes, up to 55 minutes after the retry: not read.
    for (let n = 0; n < 11; n++) expect(await passAt(300_000)).toEqual([]);
    // 60 minutes after the retry it is read once, and then waits again.
    expect(await passAt(300_000)).toEqual([b]);
    for (let n = 0; n < 11; n++) expect(await passAt(300_000)).toEqual([]);
    expect(await passAt(300_000)).toEqual([b]);

    // Another channel's change is read at once; the waiting one stays waiting.
    engine.save(a);
    expect(await passAt(300_000)).toEqual([a]);

    // The daily full pass reads every channel at once, the waiting one too, and advances
    // its mark although b failed: the pass after it reads nothing.
    expect(await passAt(FULL_REFRESH_MS)).toEqual([a, b, c]);
    expect(await passAt(300_000)).toEqual([]);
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

  it('f: a changed key reads a waiting channel at once, with one quick retry for the new key', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    const pass = async () => {
      inventory.clock.now += 300_000;
      const from = engine.detailIds.length;
      await inventory.pass();
      return readSince(engine, from);
    };
    await pass();
    expect(await pass()).toEqual([b]);
    expect(await pass()).toEqual([]);
    engine.save(b);
    expect(await pass()).toEqual([b]);
    expect(await pass()).toEqual([b]);
    expect(await pass()).toEqual([]);
    inventory.stop();
  });

  it('reread() reads the named channels again at the next pass though nothing about them changed, and no other', async () => {
    const engine = new FakeInventoryEngine(3);
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    let from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([]);
    inventory.sync.reread(ENGINE, [b.toUpperCase()]);
    inventory.sync.reread('another-engine', [a]);
    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([b]);
    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([]);
    inventory.stop();
  });

  it('g: forget() reads a waiting channel at once', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    await inventory.pass();
    let from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([]);
    inventory.sync.forget(ENGINE);
    from = engine.detailIds.length;
    await inventory.pass();
    expect(readSince(engine, from)).toEqual([a, b, c]);
    inventory.stop();
  });

  it('h: a success clears what was remembered: a later failure gets its quick retry again', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    const inventory = inventoryOf(engine, ENGINE);
    const pass = async (advance = 300_000) => {
      inventory.clock.now += advance;
      const from = engine.detailIds.length;
      const result = await inventory.pass();
      return { read: readSince(engine, from), details: result.facts?.details ?? [] };
    };
    await pass();
    expect((await pass()).read).toEqual([b]);
    expect((await pass()).read).toEqual([]);
    // The fault ends while the channel waits: its hour comes, the read works, it is sent.
    engine.failingChannels.delete(b);
    const recovered = await pass(FAILED_RETRY_MS);
    expect(recovered.read).toEqual([b]);
    expect(recovered.details.map((d) => d.channel_id)).toEqual([b]);
    expect((await pass()).read).toEqual([]);
    // It fails again with the same key (the daily full pass finds it): the count starts
    // over, so it is retried once on the next pass and then waits.
    engine.failingChannels.add(b);
    expect((await pass(FULL_REFRESH_MS)).read).toEqual([a, b, c]);
    expect((await pass()).read).toEqual([b]);
    expect((await pass()).read).toEqual([]);
    inventory.stop();
  });

  it('i: the log says which channels failed and why: ids, fixed codes and status numbers only', async () => {
    const engine = new FakeInventoryEngine(3);
    engine.failingChannels.add(b);
    // c answers 200 with a body that is not JSON: another fixed code, with its status.
    const session = engine.session;
    const broken = {
      call: async (spec: { path: string }) => {
        const answer = await session.call(spec as never);
        return spec.path.endsWith(`/channels/${c}`)
          ? { ...answer, body: `${PLANTED}not-json Made-up feed 3` }
          : answer;
      },
    };
    Object.defineProperty(engine, 'session', { get: () => broken });
    const inventory = inventoryOf(engine, ENGINE);
    const lines = (from: number) =>
      inventory.logs
        .slice(from)
        .map((line) => JSON.parse(line) as { event: string; fields: Record<string, unknown> })
        .filter((line) => line.event.startsWith('facts.detail_failed'));

    await inventory.pass();
    expect(lines(0)).toEqual([
      {
        event: 'facts.detail_failed',
        fields: { engine_id: ENGINE, failed: 2, waiting: 0, listed: 2 },
      },
      {
        event: 'facts.detail_failed_channel',
        fields: { engine_id: ENGINE, channel_id: b, code: 'engine_error', status: 500 },
      },
      {
        event: 'facts.detail_failed_channel',
        fields: { engine_id: ENGINE, channel_id: c, code: 'bad_answer', status: 200 },
      },
    ]);
    await inventory.pass();
    // Both wait now: the pass says how many it skipped and lists none.
    const from = inventory.logs.length;
    await inventory.pass();
    expect(lines(from)).toEqual([
      {
        event: 'facts.detail_failed',
        fields: { engine_id: ENGINE, failed: 0, waiting: 2, listed: 0 },
      },
    ]);
    const all = inventory.logs.join('\n');
    expect(all).not.toContain('Made-up');
    expect(all).not.toContain(PLANTED);
    inventory.stop();
  });

  it('j: a request that got no answer is logged with its code and no status; a healthy pass writes no such line', async () => {
    const healthy = inventoryOf(new FakeInventoryEngine(2), ENGINE);
    await healthy.pass();
    expect(healthy.logs.join('\n')).not.toContain('facts.detail_failed');
    healthy.stop();

    const engine = new FakeInventoryEngine(2);
    const session = engine.session;
    const dropping = {
      call: async (spec: { path: string }) => {
        if (spec.path.endsWith(`/channels/${a}`)) throw new Error('made-up socket hang up');
        return session.call(spec as never);
      },
    };
    Object.defineProperty(engine, 'session', { get: () => dropping });
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    const failed = inventory.logs
      .map((line) => JSON.parse(line) as { event: string; fields: Record<string, unknown> })
      .filter((line) => line.event === 'facts.detail_failed_channel');
    expect(failed).toEqual([
      {
        event: 'facts.detail_failed_channel',
        fields: { engine_id: ENGINE, channel_id: a, code: 'unreachable', status: null },
      },
    ]);
    expect(inventory.logs.join('\n')).not.toContain('socket hang up');
    inventory.stop();
  });

  it('k: at most 50 failed channels are listed, and the count stays whole', async () => {
    const engine = new FakeInventoryEngine(FAILED_LOG_MAX + 5);
    for (const id of engine.channels.keys()) engine.failingChannels.add(id);
    const inventory = inventoryOf(engine, ENGINE);
    await inventory.pass();
    const lines = inventory.logs.map(
      (line) => JSON.parse(line) as { event: string; fields: Record<string, unknown> },
    );
    expect(lines.filter((line) => line.event === 'facts.detail_failed_channel')).toHaveLength(
      FAILED_LOG_MAX,
    );
    expect(lines.find((line) => line.event === 'facts.detail_failed')?.fields).toEqual({
      engine_id: ENGINE,
      failed: FAILED_LOG_MAX + 5,
      waiting: 0,
      listed: FAILED_LOG_MAX,
    });
    inventory.stop();
  });
});

describe('a pass that is asked for', () => {
  it('runs after the pass in hand, and asking again while it waits adds none', async () => {
    const engine = new FakeInventoryEngine(1);
    // The list read of the first pass is held open, so the passes asked for must wait.
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    const session = engine.session;
    let listReads = 0;
    let hold = true;
    const slow = {
      call: async (spec: { path: string }) => {
        if (spec.path === '/api/channels/idsAndNames') {
          listReads += 1;
          if (hold) await held;
        }
        return session.call(spec as never);
      },
    };
    Object.defineProperty(engine, 'session', { get: () => slow });
    const inventory = inventoryOf(engine, ENGINE);
    const running = inventory.sync.run(ENGINE);
    // The engine goes down and comes back five times while the pass is in hand.
    const asked = Array.from({ length: 5 }, () => inventory.sync.request(ENGINE));
    expect(new Set(asked).size).toBe(1);
    hold = false;
    release();
    await running;
    await Promise.all(asked);
    // The pass in hand and one asked-for pass: two list reads, not six.
    expect(listReads).toBe(2);
    // Once that pass has started, a new request is a new pass.
    await inventory.sync.request(ENGINE);
    expect(listReads).toBe(3);
    // An engine this gateway does not have is nothing to do.
    await inventory.sync.request('00000000-0000-7000-8000-00000000e999');
    expect(listReads).toBe(3);
    inventory.stop();
  });

  it('M29 C3c: sends each listener’s assigned certificate alias only under the config switch, and nothing else new', async () => {
    const engine = new FakeInventoryEngine(2);
    const [first] = [...engine.channels.values()];
    first!.serverCertificateAlias = 'made-up-one';
    const inventory = inventoryOf(engine, ENGINE);
    // Without the switch (an older hub): no connector carries the key.
    const before = await inventory.pass();
    const keyed = (facts: typeof before.facts) =>
      (facts?.details ?? []).flatMap((detail) =>
        detail.connectors
          .filter((connector) => Object.hasOwn(connector, 'server_certificate_alias'))
          .map((connector) => [
            detail.channel_id,
            connector.meta_data_id,
            connector.server_certificate_alias,
          ]),
      );
    expect(before.facts?.details).toHaveLength(2);
    expect(keyed(before.facts)).toEqual([]);
    const calls = engine.detailCalls;
    // The switch comes on: every channel is read again, and the source listeners answer.
    inventory.sync.configure([{ engine_id: ENGINE, certificate_alias_facts: true } as never]);
    const after = await inventory.pass();
    inventory.stop();
    expect(engine.detailCalls).toBe(calls + 2);
    const ids = [...engine.channels.keys()];
    expect(keyed(after.facts)).toEqual([
      [ids[0], 0, 'made-up-one'],
      [ids[1], 0, null],
    ]);
    // Nothing else is new on the wire: without the key the two passes say the same.
    const bare = (facts: typeof before.facts) =>
      (facts?.details ?? []).map((detail) => ({
        ...detail,
        connectors: detail.connectors.map((connector) => {
          const rest: Record<string, unknown> = { ...connector };
          delete rest.server_certificate_alias;
          return rest;
        }),
      }));
    expect(bare(after.facts)).toEqual(bare(before.facts));
    expect(engineFactsSchema.safeParse(after.facts).success).toBe(true);
  });

  it('M34 T2: sends each connector’s security settings only under the config switch, reads every channel again when it changes, and nothing of a block it does not know', async () => {
    const engine = new FakeInventoryEngine(3);
    const [first, second, third] = [...engine.channels.values()];
    first!.serverCertificateAlias = 'made-up-one';
    // A block of a plugin Fivo does not know, with planted values in it.
    third!.sourcePlugins = {
      'com.example.madeup.ssl.SslConnectorProperties': {
        enabled: true,
        keyPassword: `${PLANTED}block-password`,
        alias: `${PLANTED}alias-like`,
      },
    };
    const inventory = inventoryOf(engine, ENGINE);
    const said = (facts: Awaited<ReturnType<typeof inventory.pass>>['facts']) =>
      (facts?.details ?? []).flatMap((detail) =>
        detail.connectors
          .filter((connector) => Object.hasOwn(connector, 'security'))
          .map((connector) => [detail.channel_id, connector.meta_data_id, connector.security]),
      );
    // An older hub sends no switch: no connector carries the key, and the frame is the one
    // an older hub's strict schema takes.
    const before = await inventory.pass();
    expect(before.facts?.details).toHaveLength(3);
    expect(said(before.facts)).toEqual([]);
    const calls = engine.detailCalls;
    // A quiet pass reads no channel.
    await inventory.pass();
    expect(engine.detailCalls).toBe(calls);
    // The switch comes on: every channel is read again and every connector answers.
    inventory.sync.configure([{ engine_id: ENGINE, connection_security_facts: true } as never]);
    const after = await inventory.pass();
    expect(engine.detailCalls).toBe(calls + 3);
    const ids = [...engine.channels.keys()];
    const nothing = {
      own_certificate_alias: null,
      trusted_aliases: [],
      trusted_cut: false,
      trust_system: null,
      client_certificate: null,
    };
    const sources = said(after.facts).filter((entry) => entry[1] === 0);
    expect(sources).toEqual([
      [
        ids[0],
        0,
        {
          encryption: 'on',
          own_certificate_alias: 'made-up-one',
          trusted_aliases: [],
          trusted_cut: false,
          trust_system: true,
          client_certificate: null,
        },
      ],
      [ids[1], 0, { encryption: 'off', ...nothing }],
      [ids[2], 0, { encryption: 'not_known', ...nothing }],
    ]);
    // Every connector of every channel carries the field, each with one of the four words.
    const all = said(after.facts);
    expect(all).toHaveLength(
      (after.facts?.details ?? []).reduce((sum, detail) => sum + detail.connectors.length, 0),
    );
    expect(new Set(all.map((entry) => (entry[2] as { encryption: string }).encryption))).toEqual(
      new Set(['on', 'off', 'not_known']),
    );
    // Nothing planted in a definition is on the wire, and nothing else is new on it.
    expect(JSON.stringify(after.facts)).not.toContain(PLANTED);
    expect(JSON.stringify(inventory.logs)).not.toContain(PLANTED);
    const bare = (facts: typeof before.facts) =>
      (facts?.details ?? []).map((detail) => ({
        ...detail,
        connectors: detail.connectors.map((connector) => {
          const rest: Record<string, unknown> = { ...connector };
          delete rest.security;
          return rest;
        }),
      }));
    expect(bare(after.facts)).toEqual(bare(before.facts));
    expect(engineFactsSchema.safeParse(after.facts).success).toBe(true);
    // The switch goes off again (the hub was rolled back): every channel is read once more
    // and nothing is sent.
    inventory.sync.configure([{ engine_id: ENGINE } as never]);
    const off = await inventory.pass();
    inventory.stop();
    expect(engine.detailCalls).toBe(calls + 6);
    expect(said(off.facts)).toEqual([]);
    void second;
  });
});
