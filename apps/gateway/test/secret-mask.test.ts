/**
 * M38 C0a: no read of the gateway shows a made-up login that stands in a login call, in any
 * script of a channel, a code template or a global script, on one line or over many, to an
 * agent or a person; and a read whose answer does not match its field list says where.
 */
import { describe, expect, it } from 'vitest';
import { RuntimeAllowList } from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';
import {
  READ_LIMITS,
  mismatchWords,
  readMismatchSchema,
  readMismatches,
  readResultSchemas,
  safeReadResult,
} from '@fivo/protocol';
import type { ReadCommand } from '@fivo/protocol';
import { ReadRunner } from '../src/reads';
import { channelAnswer } from '../../../packages/engine-connector/test/helpers/definition-xml';
import {
  LOGIN_FORMS,
  PLANTED_PASS,
  PLANTED_USER,
} from '../../../packages/engine-connector/test/helpers/login-forms';

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
type Json = Record<string, any>;
const CH = '11111111-2222-4333-8444-555555555555';
const TPL = '0bbbbbbb-cccc-4ddd-8eee-ffffffffffff';
const JS = 'com.mirth.connect.plugins.javascriptstep.JavaScriptStep';
const RULE = 'com.mirth.connect.plugins.javascriptrule.JavaScriptRule';

async function read(
  command: ReadCommand,
  args: Record<string, unknown>,
  answers: Record<string, unknown>,
  issuedBy?: string,
) {
  const allowList = new RuntimeAllowList({ sensitiveReads: () => [] });
  const lines: string[] = [];
  const write = (event: string, fields?: Record<string, unknown>) =>
    lines.push(JSON.stringify({ event, ...fields }));
  const session = {
    async call(spec: RequestSpec) {
      const entry = allowList.check(spec);
      const answer = answers[entry.id];
      if (answer === undefined) return { call: entry, status: 404, body: '' };
      const body = typeof answer === 'string' ? answer : JSON.stringify(answer);
      return {
        call: entry,
        status: 200,
        body: entry.accept === 'application/xml' ? channelAnswer(body) : body,
      };
    },
  };
  const runner = new ReadRunner({
    session: () => session as unknown as EngineSession,
    log: { info: write, warn: write, error: write },
  });
  const outcome = await runner.run('engine-1', command, args, issuedBy);
  return { outcome, lines, data: outcome.data as Json };
}

const channel = (over: Json = {}): Json => ({
  channel: {
    '@version': '4.5.2',
    id: CH,
    name: 'Made-up channel',
    description: 'made up',
    revision: 3,
    deployScript: '',
    undeployScript: '',
    preprocessingScript: '',
    postprocessingScript: '',
    sourceConnector: {
      metaDataId: 0,
      name: 'sourceConnector',
      transportName: 'Channel Reader',
      properties: { '@class': 'com.mirth.connect.connectors.vm.VmReceiverProperties' },
    },
    destinationConnectors: { connector: [] },
    ...over,
  },
});
const step = (script: string, name = 'step', sequenceNumber = 0): Json => ({
  name,
  sequenceNumber,
  enabled: true,
  script,
});
const holds = (value: unknown): boolean =>
  [PLANTED_USER, PLANTED_PASS].some((word) => JSON.stringify(value).includes(word));

describe('no read shows a login', () => {
  it.each(LOGIN_FORMS)('$name', async ({ code }) => {
    const raw = channel({
      deployScript: code,
      undeployScript: code,
      preprocessingScript: code,
      postprocessingScript: code,
      description: code,
      sourceConnector: {
        metaDataId: 0,
        name: 'sourceConnector',
        transportName: 'JavaScript Reader',
        properties: {
          '@class': 'com.mirth.connect.connectors.js.JavaScriptReceiverProperties',
          script: code,
        },
        filter: { elements: { [RULE]: step(code) } },
        transformer: { elements: { [JS]: [step(code), step('var a;', 'b', 1)] } },
      },
      destinationConnectors: {
        connector: {
          metaDataId: 1,
          name: 'Database',
          transportName: 'Database Writer',
          properties: {
            '@class': 'com.mirth.connect.connectors.jdbc.DatabaseDispatcherProperties',
            useScript: true,
            query: code,
          },
          responseTransformer: { elements: { [JS]: step(code) } },
        },
      },
    });
    // The planted login is there to be found.
    expect(holds(raw)).toBe(true);
    const answers = {
      'read-channel': raw,
      'server-version': '4.5.2',
      'read-code-template': { codeTemplate: { id: TPL, name: 't', properties: { code } } },
      'read-global-scripts': {
        map: {
          entry: ['Deploy', 'Undeploy', 'Preprocessor', 'Postprocessor'].map((name) => ({
            string: [name, code],
          })),
        },
      },
    };
    const at = (script: string, place: Json = {}): [ReadCommand, Json] => [
      'read.channel_code',
      { channel_id: CH, script, ...place },
    ];
    const reads: [ReadCommand, Json][] = [
      at('deploy'),
      at('undeploy'),
      at('preprocessor'),
      at('postprocessor'),
      at('connector_script', { meta_data_id: 0 }),
      at('filter_rule', { meta_data_id: 0, step: 0 }),
      at('transformer_step', { meta_data_id: 0, step: 0 }),
      at('response_transformer_step', { meta_data_id: 1, step: 0 }),
      ['read.channel_details', { channel_id: CH }],
      ['read.channel_definition', { channel_id: CH }],
      ['read.code_template', { code_template_id: TPL }],
      ['read.global_scripts', {}],
    ];
    for (const [command, args] of reads) {
      for (const issuedBy of [undefined, 'agent']) {
        // The definition is a person's read.
        if (command === 'read.channel_definition' && issuedBy !== undefined) continue;
        const { outcome, lines } = await read(command, args, answers, issuedBy);
        const what = `${command} ${JSON.stringify(args)} ${issuedBy ?? 'person'}`;
        expect(outcome.status, what).toBe('ok');
        expect(holds(outcome), what).toBe(false);
        expect(holds(lines), what).toBe(false);
      }
    }
  });
});

describe('a read whose answer does not match says where', () => {
  it('names the path and the kind, never a value, and refuses as before', async () => {
    const planted = 'made-up-secret-column';
    const { outcome, lines } = await read(
      'read.channel_details',
      { channel_id: CH },
      {
        'read-channel': channel(),
        'read-connector-names': `not json ${planted}`,
      },
    );
    expect(outcome).toEqual({
      status: 'failed',
      reason: 'bad_answer',
      data: { mismatch: [{ path: 'connectorNames', kind: 'engine_answer_not_readable' }] },
    });
    expect(lines).toEqual([
      JSON.stringify({
        event: 'read.failed',
        read: 'read.channel_details',
        code: 'bad_answer',
        at: 'connectorNames (engine answer not readable)',
      }),
    ]);
    expect(readMismatchSchema.safeParse(outcome.data).success).toBe(true);
  });

  it('a path holds the read’s own field names only', () => {
    const { value } = { value: { channel_id: 7, 'made up key': 'made up value', source: null } };
    const checked = readResultSchemas['read.channel_details'].safeParse(value);
    const found = readMismatches('read.channel_details', checked.error as never);
    expect(found.length).toBeGreaterThan(0);
    expect(JSON.stringify(found)).not.toContain('made up');
    const long = readResultSchemas['read.code_template'].safeParse({
      id: 'x',
      name: 'n'.repeat(300),
      revision: null,
      type: null,
      code: '',
      masked: 0,
      truncated: false,
    });
    const words = mismatchWords(readMismatches('read.code_template', long.error as never));
    expect(words).toBe('name (text too long)');
  });
});

describe('shapes Mirth allows that the details read refused', () => {
  const agentDetails = (raw: Json, answers: Json = {}) =>
    read('read.channel_details', { channel_id: CH }, { 'read-channel': raw, ...answers }, 'agent');
  const valid = (data: unknown): void => {
    // The hub checks the filtered answer against the same list again.
    const checked = readResultSchemas['read.channel_details'].safeParse(data);
    expect(checked.error?.issues ?? []).toEqual([]);
  };

  it('a text that the agent data filter makes longer than its limit is cut, not refused', async () => {
    // Digits become markers of 17 characters: 500 characters of description grow past 500.
    const raw = channel({
      description: '4711 0815 '.repeat(60),
      sourceConnector: {
        metaDataId: 0,
        name: '12345 67890 '.repeat(21),
        transportName: 'File Reader',
        properties: { host: `/in/${'48213/'.repeat(40)}` },
        filter: { elements: { [RULE]: step('', '77001 88002 '.repeat(21)) } },
      },
    });
    const { outcome, data } = await agentDetails(raw);
    expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
    valid(data);
    expect(data.description.length).toBeLessThanOrEqual(READ_LIMITS.maxTextChars);
    // Never the half of a marker.
    expect(String(data.description).replace(/\[\[hidden:[a-z]+\]\]/g, '')).not.toContain('[[');
    valid((await read('read.channel_details', { channel_id: CH }, { 'read-channel': raw })).data);
  });

  it('a script the filter makes too long says it was cut, and gives no digest to write from', () => {
    const code = 'a(4711);'.repeat(READ_LIMITS.maxCodeChars / 8);
    const script = { name: 'deploy' as const, code, masked: 0, truncated: false };
    const { value, cut } = safeReadResult('read.global_scripts', {
      scripts: [script],
      digest: 'a'.repeat(64),
    });
    expect(cut).toEqual(['scripts[].code']);
    expect(value.scripts[0]?.truncated).toBe(true);
    expect(value.digest).toBeNull();
    expect(readResultSchemas['read.global_scripts'].safeParse(value).success).toBe(true);
  });

  it('more than 500 steps, a number too large, and an international host name', async () => {
    const raw = channel({
      sourceConnector: {
        metaDataId: 0,
        name: null,
        transportName: 'HTTP Listener',
        properties: {
          host: `http://${'ü'.repeat(60)}.${'ö'.repeat(60)}.${'ä'.repeat(60)}.${'é'.repeat(50)}/`,
        },
        transformer: {
          elements: {
            [JS]: Array.from({ length: 700 }, (_, index) => step('', `s${index}`, index)),
          },
        },
      },
      destinationConnectors: {
        connector: {
          metaDataId: 1,
          name: 'd',
          properties: {
            destinationConnectorProperties: { retryIntervalMillis: '99999999999999999999' },
          },
        },
      },
    });
    const { outcome, data } = await agentDetails(raw);
    expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
    valid(data);
    expect(data.source.transformer).toHaveLength(700);
    expect(data.destinations[0].queue.retry_interval_ms).toBeNull();
  });

  it.each([
    ['an unnamed step', { transformer: { elements: { [JS]: { sequenceNumber: 0, script: '' } } } }],
    ['a number as a name', { transformer: { elements: { [JS]: step('', 5 as never) } } }],
    ['a very long name', { name: 'n'.repeat(5_000) }],
    ['a port as a variable', { properties: { remotePort: '${port}', remoteAddress: '${host}' } }],
    ['an unknown class', { transportName: null, properties: { '@class': 'x.Made$Up' } }],
    ['an unknown step class', { filter: { elements: { 'x.y.Unknown-Rule': step('') } } }],
    ['no step list', { filter: null, transformer: { elements: null } }],
    ['nothing but an id', { name: null, properties: null }],
  ])('%s is answered', async (_name, over) => {
    const connector = { metaDataId: 1, name: 'd', transportName: 'x', properties: {}, ...over };
    for (const connectors of [connector, [connector], [connector, connector, connector]]) {
      const raw = channel({
        exportData: { metadata: null },
        destinationConnectors: { connector: connectors },
      });
      const { outcome, data } = await agentDetails(raw, {
        'read-metadata-columns': { list: null },
        'read-connector-names': { map: null },
      });
      expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
      valid(data);
    }
  });
});
