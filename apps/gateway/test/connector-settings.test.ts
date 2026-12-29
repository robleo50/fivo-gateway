/**
 * M38 C0b: `read.connector_settings` and `read.document_template` through the gateway's own
 * read runner. The leak test plants made-up logins and made-up patients in every property of
 * every connector class, listed or not, and searches what an agent gets and what is logged.
 */
import { describe, expect, it } from 'vitest';
import { RuntimeAllowList } from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import {
  SAFE_VIEW_INVENTORY,
  readJsonSchema,
  readResultSchemas,
  safeAnswer,
  safeReadResult,
  safeScope,
  safeText,
  stringLeaves,
} from '@fivo/protocol';
import type { ReadCommand, SafeKind } from '@fivo/protocol';
import { ReadRunner } from '../src/reads';
import { connectorSettings } from '../../../packages/engine-connector/src/reads/connector-settings';
import { listedSettingNames } from '../../../packages/engine-connector/src/reads/connector-settings-list';
import {
  CHANNEL_ID,
  channelWith,
  connectorPerClass,
  planted,
} from '../../../packages/engine-connector/test/helpers/all-connectors';
import type { Json } from '../../../packages/engine-connector/test/helpers/all-connectors';
import { channelAnswer } from '../../../packages/engine-connector/test/helpers/definition-xml';
import { PLANTS, leaksIn } from '../../../packages/protocol/src/safe-view-plants';

const SETTINGS = 'read.connector_settings' as const;
const TEMPLATE = 'read.document_template' as const;
const PASS = 'made-Up-pw-7731';
const USER = 'madeupuser';
const SECRET = /made-Up-pw|madeupuser|made-Up-key/i;

async function read(
  command: ReadCommand,
  connector: Json,
  issuedBy?: string,
): Promise<{ data: Json; status: string; lines: string[] }> {
  const { channel, metaDataId } = channelWith(connector);
  const allowList = new RuntimeAllowList({ sensitiveReads: () => [] });
  const lines: string[] = [];
  const write = (event: string, fields?: Record<string, unknown>) =>
    lines.push(JSON.stringify({ event, ...fields }));
  const session = {
    async call(spec: RequestSpec) {
      const entry = allowList.check(spec);
      expect(entry.id).toBe('read-channel');
      return { call: entry, status: 200, body: channelAnswer(JSON.stringify({ channel })) };
    },
  };
  const runner = new ReadRunner({
    session: () => session as unknown as EngineSession,
    log: { info: write, warn: write, error: write },
  });
  const outcome = await runner.run(
    'engine-1',
    command,
    { channel_id: CHANNEL_ID, meta_data_id: metaDataId },
    issuedBy,
  );
  return { data: outcome.data as Json, status: outcome.status, lines };
}

const LOGIN =
  /^(?:.*\.)?(?:username|password|passcode|passPhrase|keyPW|keyStorePW|trustStorePW|proxyPassword)$/;
/** A connector with `text` in every property, a login in its own, and three unlisted ones. */
const full = (connector: Json, text: string): Json => {
  const plant = (at: string): unknown =>
    LOGIN.test(at) ? (/username$/.test(at) ? USER : PASS) : text;
  const properties = planted(connector.properties, plant) as Json;
  for (const name of ['headers', 'parameters', 'responseHeaders', 'connectionProperties']) {
    if (name in properties)
      properties[name] = {
        '@class': 'linked-hash-map',
        entry: [
          { string: [text, text] },
          { string: ['Quorvath-Zimbleton', text] },
          { string: ['X-Api-Key', 'made-Up-key-1'] },
        ],
      };
  }
  return {
    ...connector,
    transportName: text,
    transformer: planted(
      {
        ...(connector.transformer ?? {}),
        inboundTemplate: text,
        outboundTemplate: text,
        inboundDataType: text,
      },
      plant,
    ),
    properties: {
      ...properties,
      // A name in the place of a key: of a property, of a header and of a plugin's option.
      zimbletonOption: text,
      unlistedOne: text,
      unlistedTwo: { inner: text, entry: { string: [text, text] } },
      pluginProperties: {
        'com.mirth.connect.plugins.httpauth.basic.BasicHttpAuthProperties': {
          realm: text,
          credentials: { entry: { string: [USER, PASS] } },
        },
        'com.acme.mirth.AcmeProperties': { quorvathOption: text },
      },
    },
  };
};

/** The texts put in every property: each patient, and each way a login can stand in a text. */
const TEXTS = [
  ...PLANTS.map((plant) => plant.value.replace(/\r/g, '\n')),
  ...PLANTS.map((plant) => `<b title="x">${plant.value.replace(/[\r<>&]/g, ' ')}</b>\${name}`),
  ...PLANTS.map((plant) => `\${name} // ${plant.value.replace(/\r/g, ' ')}`),
  `password=${PASS}`,
  `https://${USER}:${PASS}@partner.example.test/a?key=${PASS}`,
  `jdbc:sqlserver://db.example.test;user=${USER};password=${PASS}`,
  `var c = DatabaseConnectionFactory.createDatabaseConnection('d', 'u',\n '${USER}',\n '${PASS}');`,
  `text with ${PASS} inside`,
];

/** The answer as it is searched: a digest is hexadecimal and a count a number, so any two digits
 * can stand in them. */
const searched = (answer: unknown): string =>
  JSON.stringify({ ...(answer as Json), digest: null, masked: 0, hidden_markers: 0 });

describe('the leak test: every property of every connector class', () => {
  it('shows an agent no planted detail and no login, and logs none', async () => {
    const lines: string[] = [];
    let answers = 0;
    let unfiltered = 0;
    for (const [name, connector] of connectorPerClass()) {
      for (const text of TEXTS) {
        const loaded = full(connector, text);
        const { data, status, lines: logged } = await read(SETTINGS, loaded, 'agent');
        expect(status, name).toBe('ok');
        const shown = searched(data);
        expect(leaksIn(shown), `${name}: ${text}`).toEqual([]);
        expect(shown, `${name}: ${text}`).not.toMatch(SECRET);
        expect(readResultSchemas[SETTINGS].safeParse(data).success).toBe(true);
        lines.push(...logged);
        answers++;
        // A person's answer is not filtered: it has the text, and still no login.
        const person = await read(SETTINGS, loaded);
        expect(JSON.stringify(person.data), `${name}: ${text}`).not.toMatch(SECRET);
        unfiltered += leaksIn(JSON.stringify(person.data)).length;
        // M38 C1b: the digest is of the masked view before the filter, so an agent gets it
        // keyed by the gateway: never the one it could compute from a guess.
        expect(data.digest === null).toBe(person.data.digest === null);
        if (data.digest !== null) expect(data.digest).not.toBe(person.data.digest);
      }
    }
    expect(answers).toBe(20 * TEXTS.length);
    expect(unfiltered, 'the plants are there to be found').toBeGreaterThan(1_000);
    expect(leaksIn(lines.join('\n'))).toEqual([]);
    expect(lines.join('\n')).not.toMatch(SECRET);
  }, 60_000);

  it('fails when a kind is wrong or a field has none', () => {
    const { channel, metaDataId } = channelWith(
      full(
        connectorPerClass().get('com.mirth.connect.connectors.file.FileReceiverProperties') as Json,
        'Quorvath Zimbleton',
      ),
    );
    const built = connectorSettings({ channel }, metaDataId, {
      maxCodeChars: 65_536,
      maxTextChars: 500,
    }) as Json;
    const listed = SAFE_VIEW_INVENTORY[SETTINGS] as Record<string, SafeKind>;
    const run = (kinds: Record<string, SafeKind>) =>
      safeAnswer(built, safeScope(kinds, stringLeaves(readJsonSchema(SETTINGS))));
    const path = 'settings[].folder';
    // As shipped: nothing.
    expect(leaksIn(searched(run(listed).value))).toEqual([]);
    expect(run(listed).unlisted).toEqual([]);
    // The kind of one field taken away: the filter hides the field and names it as unlisted.
    const without = Object.fromEntries(Object.entries(listed).filter(([field]) => field !== path));
    const bare = run(without);
    expect(bare.unlisted).toEqual([path]);
    expect(leaksIn(searched(bare.value))).toEqual([]);
    // The same field called safe: the leak test finds the name.
    const wrong = leaksIn(searched(run({ ...listed, [path]: 'fixed' }).value));
    expect(wrong).toEqual(expect.arrayContaining(['quorvath', 'zimbleton']));
    process.stdout.write(
      `\nleak test with the kind of ${path} removed: unlisted ${JSON.stringify(bare.unlisted)}; ` +
        `with the kind "fixed": leaks ${JSON.stringify(wrong)}\n`,
    );
  });

  it('knows every property name the connector lists, and no other', () => {
    for (const name of listedSettingNames())
      expect(safeText(name, 'setting_name').text, name).toBe(name);
    expect(safeText('zimbletonOption', 'setting_name').text).toBe('[[hidden:text]]');
  });
});

describe('a Document Writer template', () => {
  const writer = (template: string): Json => ({
    transportName: 'Document Writer',
    name: 'Made-up report',
    properties: {
      '@class': 'com.mirth.connect.connectors.doc.DocumentDispatcherProperties',
      documentType: 'pdf',
      password: PASS,
      template,
    },
  });
  it('shows an agent no planted detail and no login', async () => {
    for (const text of TEXTS) {
      for (const template of [text, `<html><p style="margin: 1px">${text}</p>\${a}</html>`]) {
        const { data, status, lines } = await read(TEMPLATE, writer(template), 'agent');
        expect(status).toBe('ok');
        expect(leaksIn(JSON.stringify([{ ...data, digest: null }, lines])), template).toEqual([]);
        expect(JSON.stringify([data, lines]), template).not.toMatch(SECRET);
      }
    }
  });

  it('cuts a long one with no digest, and answers not_found for another connector', async () => {
    const long = await read(TEMPLATE, writer('<p>Quorvath</p>'.repeat(4_000)), 'agent');
    // 60,000 characters as the engine holds it; the markers make it longer than the limit.
    expect(long.data).toMatchObject({ truncated: true, digest: null });
    expect(long.data.template.length).toBeLessThanOrEqual(65_536);
    expect(long.data.template.replaceAll('[[hidden:text]]', '')).not.toContain('[');
    const other = await read(
      TEMPLATE,
      { transportName: 'x', properties: { '@class': 'made.up.OtherDispatcherProperties' } },
      'agent',
    );
    expect(other.status).toBe('failed');
  });
});

describe('what an agent sees', () => {
  it('of a File Reader and of a report template', async () => {
    const reader: Json = {
      transportName: 'File Reader',
      name: 'Source',
      properties: {
        '@class': 'com.mirth.connect.connectors.file.FileReceiverProperties',
        pluginProperties: null,
        pollConnectorProperties: {
          pollingType: 'INTERVAL',
          pollOnStart: false,
          pollingFrequency: 5000,
        },
        sourceConnectorProperties: { responseVariable: 'None', processingThreads: 1 },
        scheme: 'SFTP',
        host: 'sftp.example.test/zimbleton/inbound',
        fileFilter: '*.hl7',
        username: USER,
        password: PASS,
        afterProcessingAction: 'MOVE',
        moveToDirectory: '/data/archive',
        charsetEncoding: 'UTF-8',
        acmeOption: 'made up',
      },
      transformer: {
        inboundDataType: 'HL7V2',
        inboundTemplate: 'MSH|made up',
        inboundProperties: {
          serializationProperties: {
            '@class': 'com.mirth.connect.plugins.datatypes.hl7v2.HL7v2SerializationProperties',
            useStrictParser: false,
            segmentDelimiter: '\\r',
          },
        },
      },
    };
    const settings = await read(SETTINGS, reader, 'agent');
    expect(settings.data).toMatchObject({
      type: 'file_reader',
      class: 'file_receiver_properties',
      known: true,
      login: 'set',
      hidden_markers: 3,
      truncated: false,
    });
    expect(settings.data.settings).toEqual([
      { property: 'pollConnectorProperties.pollingType', setting: 'INTERVAL' },
      { property: 'pollConnectorProperties.pollOnStart', flag: false },
      { property: 'pollConnectorProperties.pollingFrequency', number: 5000 },
      { property: 'sourceConnectorProperties.responseVariable', setting: 'None' },
      { property: 'sourceConnectorProperties.processingThreads', number: 1 },
      { property: 'scheme', setting: 'SFTP' },
      { property: 'host', folder: '[[hidden:text]]' },
      // The rule of a host does not know the ending `hl7`: hidden, as in every read today.
      { property: 'fileFilter', folder: '[[hidden:text]]' },
      { property: 'afterProcessingAction', setting: 'MOVE' },
      { property: 'moveToDirectory', folder: '/data/archive' },
      { property: 'charsetEncoding', setting: 'UTF-8' },
    ]);
    expect(settings.data.not_shown).toEqual([
      { property: 'username', reason: 'secret', read_with: null },
      { property: 'password', reason: 'secret', read_with: null },
      { property: '[[hidden:text]]', reason: 'unknown_property', read_with: null },
    ]);
    const report = await read(
      TEMPLATE,
      {
        transportName: 'Document Writer',
        name: 'Report',
        properties: {
          '@class': 'com.mirth.connect.connectors.doc.DocumentDispatcherProperties',
          documentType: 'pdf',
          template:
            '<html><style>td { padding: 2px; font-family: Arial }</style><body><h1>Zimbleton Clinic</h1>' +
            '<img src="data:image/png;base64,iVBORw0KGgo="/><p>Patient name: ${patientName}</p></body></html>',
        },
      },
      'agent',
    );
    expect(report.data.template).toBe(
      '<html><style>td { padding: 2px; font-family: Arial }</style><body><h1>[[hidden:text]] Clinic</h1>' +
        '<img src="[[hidden:text]]"/><p>Patient name: ${patientName}</p></body></html>',
    );
    expect(report.data.hidden_markers).toBe(2);
    // The api filters the same answer again: nothing changes.
    expect(safeReadResult(SETTINGS, settings.data).value).toEqual(settings.data);
    expect(safeReadResult(TEMPLATE, report.data).value).toEqual(report.data);
    process.stdout.write(
      `\nfivo_get_connector_settings, as an agent sees it:\n${JSON.stringify(settings.data, null, 1)}\n` +
        `\nfivo_get_document_template, as an agent sees it:\n${JSON.stringify(report.data, null, 1)}\n`,
    );
  });
});
