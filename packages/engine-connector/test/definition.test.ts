import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  DEFINITION_MASK,
  DEFINITION_MASKED_PATHS,
  READ_CATALOGUE,
  ReadError,
  maskChannelDefinition,
  readCalls,
  runChannelDefinitionRead,
  runRead,
} from '../src/index';
import type { ReadLimits, RequestSpec } from '../src/index';
import { channelAnswer } from './helpers/definition-xml';

const FIXTURES = join(__dirname, 'fixtures');
const CHANNEL_ID = '11111111-2222-4333-8444-555555555555';
const PLANTED = /fake-pass-\d+/g;

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
type Json = Record<string, any>;
const load = (version: string, file: string): Json =>
  JSON.parse(readFileSync(join(FIXTURES, `channel-definition-${version}`, file), 'utf8'));

/** Every planted fake secret in a text. */
const planted = (text: string): string[] => [...new Set(text.match(PLANTED) ?? [])];

function transport(body: string, version = '4.5.2', calls: RequestSpec[] = []) {
  return {
    calls,
    async call(spec: RequestSpec) {
      calls.push(spec);
      if (spec.path === '/api/server/version') return { status: 200, body: version };
      // M20: a channel is read as XML; the fixtures here are its JSON form.
      if (spec.path === `/api/channels/${CHANNEL_ID}`) {
        return { status: 200, body: channelAnswer(body) };
      }
      return { status: 404, body: '' };
    },
  };
}

const LIMITS: ReadLimits = {
  maxPage: 100,
  maxItems: 2000,
  maxCodeChars: 65536,
  maxTextChars: 500,
  maxContentChars: 32768,
  maxAnswerBytes: 4 * 1024 * 1024,
  maxDefinitionBytes: 16 * 1024 * 1024,
  maxDefinitionReadBytes: 3 * 1024 * 1024,
};

/** The channel with its source's properties replaced by one receiver's. */
function withReceiver(channel: Json, cls: string, props: Json): Json {
  const copy = structuredClone(channel);
  copy.channel.sourceConnector.properties = { '@class': cls, ...props };
  return copy;
}

/** The connector of `channel` whose properties are of class `cls`. */
function connectorOf(channel: Json, cls: string): Json {
  const all = [channel.channel.sourceConnector, ...channel.channel.destinationConnectors.connector];
  const found = all.find((connector: Json) => connector.properties['@class'] === cls);
  if (found === undefined) throw new Error(`no connector ${cls}`);
  return found;
}

function at(object: Json, path: string): unknown {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- walks any JSON
  return path.split('.').reduce<any>((node, key) => {
    if (node === undefined || node === null) return undefined;
    if (key === '*') return Object.values(node)[0];
    return node[key];
  }, object);
}

describe('read.channel_definition: masking per connector type (M20 U3a)', () => {
  for (const version of ['4.5.2', '4.0.1']) {
    const channel = load(version, 'channel.json');
    const receivers = load(version, 'receivers.json');

    it(`${version}: no planted secret is left in the masked definition (all destinations, HTTP Listener)`, () => {
      const raw = JSON.stringify(channel);
      expect(planted(raw).length).toBeGreaterThan(15);
      const { definition, maskedFields } = maskChannelDefinition(channel);
      expect(planted(definition)).toEqual([]);
      expect(maskedFields).toBeGreaterThanOrEqual(planted(raw).length);
      expect(definition).toContain(DEFINITION_MASK);
    });

    for (const [cls, props] of Object.entries(receivers)) {
      it(`${version}: receiver ${cls.split('.').pop()} leaks no planted secret`, () => {
        const swapped = withReceiver(channel, cls, props as Json);
        const { definition } = maskChannelDefinition(swapped);
        expect(planted(definition)).toEqual([]);
      });
    }

    for (const [cls, paths] of Object.entries(DEFINITION_MASKED_PATHS)) {
      it(`${version}: ${cls.split('.').pop()} masks its listed paths and keeps each key`, () => {
        const receiver = receivers[cls] as Json | undefined;
        const source = receiver === undefined ? channel : withReceiver(channel, cls, receiver);
        const masked = JSON.parse(maskChannelDefinition(source).definition) as Json;
        const connector = connectorOf(masked, cls);
        const original = connectorOf(source, cls);
        expect(planted(JSON.stringify(connector))).toEqual([]);
        for (const path of paths) {
          const key = path.split(' ')[0] as string;
          const before = at(original.properties, key);
          const after = at(connector.properties, key);
          expect(before, `${cls} ${key} is in the fixture`).toBeDefined();
          // The key is kept: a later save can tell "unchanged" from "cleared".
          expect(after, `${cls} ${key} is still present`).toBeDefined();
          if (!path.includes('(')) {
            expect(JSON.stringify(after)).toContain(DEFINITION_MASK);
          }
        }
      });
    }
  }

  it('keeps what is not a secret, and the structure, as it was', () => {
    const channel = load('4.5.2', 'channel.json');
    const masked = JSON.parse(maskChannelDefinition(channel).definition) as Json;
    expect(masked.channel.id).toBe(CHANNEL_ID);
    expect(masked.channel.revision).toBe(5);
    expect(masked.channel['@version']).toBe('4.5.2');
    const http = connectorOf(masked, 'com.mirth.connect.connectors.http.HttpDispatcherProperties');
    expect(http.properties.username).toBe('fake-http-user');
    expect(http.properties.password).toBe(DEFINITION_MASK);
    expect(http.properties.proxyAddress).toBe('');
    expect(http.properties.host).toBe(
      `https://${DEFINITION_MASK}@partner.example.test:8443/api/results?token=${DEFINITION_MASK}`,
    );
    expect(http.properties.headers.entry[0].string).toBe('X-Api-Key');
    expect(http.properties.headers.entry[0].list.string).toBe(DEFINITION_MASK);
    expect(http.properties.headers.entry[1].list.string).toBe('application/json');
    // Sample messages are content: replaced whole.
    expect(http.transformer.inboundTemplate).toBe(DEFINITION_MASK);
    expect(masked.channel.deployScript).toBe(
      `var password = '${DEFINITION_MASK}';\nglobalMap.put('stage', 'one');`,
    );
    expect(masked.channel.preprocessingScript).toBe('return message;');
    // Same keys everywhere: only values change.
    const keys = (node: unknown): string[] =>
      node !== null && typeof node === 'object'
        ? Object.entries(node).flatMap(([key, value]) => [key, ...keys(value)])
        : [];
    expect(keys(masked)).toEqual(keys(channel));
  });

  it('leaves an empty password empty (cleared stays visible)', () => {
    const channel = load('4.5.2', 'channel.json');
    connectorOf(
      channel,
      'com.mirth.connect.connectors.smtp.SmtpDispatcherProperties',
    ).properties.password = '';
    const masked = JSON.parse(maskChannelDefinition(channel).definition) as Json;
    const smtp = connectorOf(masked, 'com.mirth.connect.connectors.smtp.SmtpDispatcherProperties');
    expect(smtp.properties.password).toBe('');
  });
});

describe('read.channel_definition: the read', () => {
  it('uses only the backup GET and the server version: no new allow-list path', () => {
    expect(READ_CATALOGUE['read.channel_definition']).toEqual(['channel', 'serverVersion']);
    const ids = readCalls().map((call) => call.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  for (const version of ['4.5.2', '4.0.1']) {
    it(`answers on the ${version} fixture`, async () => {
      const body = JSON.stringify(load(version, 'channel.json'));
      const calls: RequestSpec[] = [];
      const answer = await runRead(
        transport(body, version, calls),
        'read.channel_definition',
        { channel_id: CHANNEL_ID },
        LIMITS,
      );
      expect(Object.keys(answer).sort()).toEqual(
        ['definition', 'engineVersion', 'maskedFields', 'revision', 'sizeBytes'].sort(),
      );
      expect(answer.revision).toBe(5);
      expect(answer.engineVersion).toBe(version);
      expect(answer.sizeBytes).toBe(Buffer.byteLength(answer.definition as string, 'utf8'));
      expect(planted(answer.definition as string)).toEqual([]);
      expect(calls.map((call) => `${call.method} ${call.path}`)).toEqual([
        'GET /api/server/version',
        `GET /api/channels/${CHANNEL_ID}`,
      ]);
      // For the report: sizes and counts only, never the definition.
      process.stdout
        .write(`channel_definition ${version}: revision=${answer.revision} maskedFields=${answer.maskedFields} sizeBytes=${answer.sizeBytes} engineAnswerBytes=${Buffer.byteLength(body)}
`);
    });
  }

  it('refuses a definition over the backup limit with definition_too_large', async () => {
    const channel = load('4.5.2', 'channel.json');
    channel.channel.description = 'x'.repeat(3 * 1024 * 1024);
    const error = await runChannelDefinitionRead(
      transport(JSON.stringify(channel)),
      CHANNEL_ID,
      '4.5.2',
      { maxDefinitionBytes: 3 * 1024 * 1024 },
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ReadError);
    expect((error as ReadError).code).toBe('definition_too_large');
    expect(String((error as Error).message)).not.toMatch(PLANTED);
  });

  it('answers not_found for another channel and bad_answer for no revision', async () => {
    const other = load('4.5.2', 'channel.json');
    other.channel.id = '99999999-2222-4333-8444-555555555555';
    await expect(
      runChannelDefinitionRead(transport(JSON.stringify(other)), CHANNEL_ID, '4.5.2', {
        maxDefinitionBytes: 1e7,
      }),
    ).rejects.toMatchObject({ code: 'not_found' });
    const noRevision = load('4.5.2', 'channel.json');
    delete noRevision.channel.revision;
    await expect(
      runChannelDefinitionRead(transport(JSON.stringify(noRevision)), CHANNEL_ID, '4.5.2', {
        maxDefinitionBytes: 1e7,
      }),
    ).rejects.toMatchObject({ code: 'bad_answer' });
  });
});
