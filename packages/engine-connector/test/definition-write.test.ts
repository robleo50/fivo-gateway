/**
 * M20 (XML definition writes): the JSON to XML converter, the one write helper, the read back
 * after a write, and the scan that keeps every definition write on XML.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  DEFINITION_WRITE_CALLS,
  DefinitionJsonError,
  DefinitionWriteError,
  ImportError,
  RollbackError,
  RuntimeAllowList,
  RuntimeAllowListError,
  SettingsError,
  definitionJsonToXml,
  definitionXmlToJson,
  globalScriptsSha256,
  parseGlobalScripts,
  runBackup,
  runChannelImport,
  runChannelRollback,
  runChannelSave,
  runDefinitionUpdate,
  runSettingsRollback,
  runSettingsUpdate,
  runtimeCalls,
  sendDefinition,
  settingsSha256,
  storedDiffers,
  wireFailureCode,
} from '../src/index';
import type { DefinitionWriteCall, RequestSpec } from '../src/index';

const FIXTURES = path.join(import.meta.dirname, 'fixtures');
const RECORDED = path.join(FIXTURES, 'definition-xml-4.5.2');
const SETTINGS = path.join(FIXTURES, 'settings-xml-4.5.2');
const MAX = 3 * 1024 * 1024;
const BIG = 64 * 1024 * 1024;
const MARKER = 'PLANTED_MARKER_5d2a';
const ID = '0a000000-0000-4000-8000-0000000000a1';
const TEMPLATE = '0a000000-0000-4000-8000-0000000000c1';

const recorded = readdirSync(RECORDED)
  .filter((file) => file.endsWith('.json.gz'))
  .map((file) => file.replace('.json.gz', ''));
const gz = (name: string): string =>
  gunzipSync(readFileSync(path.join(RECORDED, name))).toString('utf8');
const codeOf = (run: () => unknown): string => {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(DefinitionJsonError);
    expect((error as Error).message).not.toContain(MARKER);
    return (error as DefinitionJsonError).code;
  }
  return 'ok';
};

describe('definitionJsonToXml', () => {
  it('has all 27 recorded channels', () => {
    expect(recorded).toHaveLength(27);
  });

  it.each(recorded)(
    '%s: the XML written reads back as the same JSON text, byte for byte',
    (name) => {
      const json = gz(`${name}.json.gz`);
      const xml = definitionJsonToXml(json, BIG, { roots: ['channel'] });
      expect(definitionXmlToJson(xml, BIG)).toBe(json);
      // And it is the engine's own XML in everything the read side keeps.
      expect(definitionXmlToJson(gz(`${name}.xml.gz`), BIG)).toBe(json);
    },
  );

  it.each(['global-scripts', 'configuration-map', 'code-template', 'code-template-libraries'])(
    '%s: the engine’s XML converts to its JSON byte for byte, and writes back the same',
    (name) => {
      const xml = readFileSync(path.join(SETTINGS, `${name}.xml`), 'utf8');
      const json = readFileSync(path.join(SETTINGS, `${name}.json`), 'utf8');
      expect(definitionXmlToJson(xml, BIG)).toBe(json);
      expect(definitionXmlToJson(definitionJsonToXml(json, BIG), BIG)).toBe(json);
    },
  );

  it('writes attributes, text, repeated elements, null and empty text by the engine’s rules', () => {
    expect(
      definitionJsonToXml(
        '{"a":{"b":[1,"two",null,{"@k":"v","$":"t"}],"@version":"4.5.2","c":"","d":null,"e":[],"f":true,"g":{}}}',
        MAX,
      ),
    ).toBe('<a version="4.5.2"><b>1</b><b>two</b><b/><b k="v">t</b><c/><d/><f>true</f><g/></a>');
  });

  it('keeps a number as the text it is: never through a JavaScript number', () => {
    expect(
      definitionJsonToXml('{"a":{"n":[1.50,1E+5,12345678901234567890,-0.0,0.1e-7]}}', MAX),
    ).toBe('<a><n>1.50</n><n>1E+5</n><n>12345678901234567890</n><n>-0.0</n><n>0.1e-7</n></a>');
  });

  it('writes every character outside ASCII as itself, in UTF-8, with no reference', () => {
    const text = 'é – “” Ł 日 \u{1F44D}\u{1F34F}';
    const xml = definitionJsonToXml(JSON.stringify({ a: { '@t': text, b: text } }), MAX);
    expect(xml).toBe(`<a t="${text}"><b>${text}</b></a>`);
    expect(xml).not.toContain('&#');
    // An escaped pair in the JSON text is the same character.
    expect(definitionJsonToXml('{"a":"\\ud83d\\udc4d \\u00e9"}', MAX)).toBe('<a>\u{1F44D} é</a>');
  });

  it('escapes markup, keeps a carriage return as a reference and never trims', () => {
    expect(definitionJsonToXml(JSON.stringify({ a: '  <b> & "q" ]]> \t\r\n  ' }), MAX)).toBe(
      '<a>  &lt;b&gt; &amp; "q" ]]&gt; \t&#xD;\n  </a>',
    );
    expect(definitionJsonToXml(JSON.stringify({ a: { '@k': 'x"\t\r\n<&>' } }), MAX)).toBe(
      '<a k="x&quot;&#x9;&#xD;&#xA;&lt;&amp;&gt;"/>',
    );
  });

  it('moves an attribute that stands after a child, as the engine does', () => {
    expect(definitionJsonToXml('{"a":{"b":1,"@k":"v"}}', MAX)).toBe('<a k="v"><b>1</b></a>');
  });

  it('refuses a character XML 1.0 forbids, with its own code', () => {
    for (const text of ['\u0001', 'a\u0000b', '\u000b', '\u001f', '￾', '￿', '\ud83d', '\udc4d x']) {
      const json = JSON.stringify({ a: { b: `${MARKER}${text}` } });
      expect(
        codeOf(() => definitionJsonToXml(json, MAX)),
        JSON.stringify(text),
      ).toBe('forbidden_character');
      const attribute = JSON.stringify({ a: { '@k': `${MARKER}${text}` } });
      expect(codeOf(() => definitionJsonToXml(attribute, MAX))).toBe('forbidden_character');
    }
    // Tab, line feed, carriage return, U+0085 and U+FFFD are allowed.
    expect(codeOf(() => definitionJsonToXml(JSON.stringify({ a: '\t\n\r\u0085�' }), MAX))).toBe(
      'ok',
    );
  });

  it('refuses what is not one definition, with one code and none of its text', () => {
    const deep = `${'{"a":'.repeat(61)}"${MARKER}"${'}'.repeat(61)}`;
    for (const json of [
      `not json ${MARKER}`,
      `{"a":"${MARKER}"} trailing`,
      `{"a":"${MARKER}","a":"twice"}`,
      `{"a":{"b":1,"b":"${MARKER}"}}`,
      `{"a":1,"b":"${MARKER}"}`,
      `["${MARKER}"]`,
      `"${MARKER}"`,
      `{"a":["${MARKER}"]}`,
      `{"a":{"b":[["${MARKER}"]]}}`,
      `{"a":{"b c":"${MARKER}"}}`,
      `{"a":{"x:b":"${MARKER}"}}`,
      `{"a":{"@xmlns":"${MARKER}"}}`,
      `{"a":{"@x:k":"${MARKER}"}}`,
      `{"a":{"@k":{"b":"${MARKER}"}}}`,
      `{"1a":"${MARKER}"}`,
      `{"a":{"$":"${MARKER}","b":1}}`,
      `{"a":{"$":{"b":"${MARKER}"}}}`,
      `{"a":"${MARKER}\\x"}`,
      `{"a":"${MARKER}\n"}`,
      `{"a":01}`,
      `{"a":1.}`,
      `{"a":NaN}`,
      `{"a":"${MARKER}`,
      '{}',
      deep,
    ]) {
      expect(
        codeOf(() => definitionJsonToXml(json, MAX)),
        json.slice(0, 40),
      ).toBe('bad_definition');
    }
    // Sixty levels are as deep as the read side reads.
    const sixty = `${'{"a":'.repeat(60)}1${'}'.repeat(60)}`;
    expect(definitionXmlToJson(definitionJsonToXml(sixty, MAX), MAX)).toBe(sixty);
  });

  it('measures the limit on the JSON text and on the XML', () => {
    const json = JSON.stringify({ a: { b: 'x'.repeat(100) } });
    expect(codeOf(() => definitionJsonToXml(json, Buffer.byteLength(json) - 1))).toBe('too_large');
    // Longer as XML than as JSON: within the limit as JSON, over it as XML.
    const grows = JSON.stringify({ a: { longElementName: ['<', '<', '<', '<', '<', '<'] } });
    expect(codeOf(() => definitionJsonToXml(grows, Buffer.byteLength(grows)))).toBe('too_large');
  });

  it('the root: a named one, a bare definition under it, and the revision written', () => {
    const options = { roots: ['channel'], bare: true, revision: 7 };
    expect(definitionJsonToXml('{"channel":{"id":"x","revision":3}}', MAX, options)).toBe(
      '<channel><id>x</id><revision>7</revision></channel>',
    );
    expect(definitionJsonToXml('{"id":"x","name":"n"}', MAX, options)).toBe(
      '<channel><id>x</id><name>n</name><revision>7</revision></channel>',
    );
    for (const json of ['{"codeTemplate":{"id":"x"}}', '{"list":{"channel":{"id":"x"}}}']) {
      expect(
        codeOf(() => definitionJsonToXml(json, MAX, options)),
        json,
      ).toBe('bad_definition');
    }
    expect(
      codeOf(() => definitionJsonToXml('{"id":"x","name":"n"}', MAX, { roots: ['map'] })),
    ).toBe('bad_definition');
    expect(
      codeOf(() =>
        definitionJsonToXml('{"channel":{}}', MAX, { roots: ['channel'], revision: -1 }),
      ),
    ).toBe('bad_definition');
  });
});

const channel = (description: string, revision = 4): string =>
  JSON.stringify({
    channel: {
      '@version': '4.5.2',
      id: ID,
      name: 'Made-up write',
      description,
      revision,
      sourceConnector: { metaDataId: 0, name: 'Source' },
      exportData: { metadata: { enabled: true, lastModified: { time: 1, timezone: 'UTC' } } },
    },
  });

/**
 * An engine in memory, behind the real gate. It answers every definition read as XML, takes a
 * write as the engine does (the next revision), and `store` says what it keeps of a text.
 */
function engine(start: string | undefined, store: (xml: string) => string = (xml) => xml) {
  const gate = new RuntimeAllowList();
  const calls: RequestSpec[] = [];
  let held = start === undefined ? undefined : definitionJsonToXml(start, BIG);
  return {
    calls,
    writes: () => calls.filter((spec) => spec.method !== 'GET'),
    call: (spec: RequestSpec) => {
      const entry = gate.check(spec);
      calls.push(spec);
      if (spec.method === 'GET') {
        if (held === undefined) return Promise.resolve({ status: 404, body: '' });
        expect(entry.accept).toBe('application/xml');
        return Promise.resolve({ status: 200, body: held });
      }
      const sent = store(spec.body?.text ?? '');
      held = /<revision>\d+<\/revision>/.test(sent)
        ? sent.replace(
            /<revision>(\d+)<\/revision>/,
            (_all, n: string) => `<revision>${Number(n) + 1}</revision>`,
          )
        : sent;
      return Promise.resolve(
        entry.id.startsWith('update-global') || entry.id.startsWith('update-configuration')
          ? { status: 204, body: '' }
          : { status: 200, body: '{"boolean":true}' },
      );
    },
  };
}
/** What a windows-1252 JVM did to a JSON body: every character outside ASCII is `?`. */
// eslint-disable-next-line no-control-regex
const damaged = (xml: string): string => xml.replace(/[^\u0000-\u007f]/gu, '?');
const LIMITS = { maxDefinitionBytes: MAX };

const START_EDIT = '2026-12-10T08:00:00-0000';

describe('sendDefinition', () => {
  it('is the one request: XML body, the path of the call, startEdit for a channel update only', async () => {
    for (const [call, json, id, expected] of [
      ['update-channel', channel('x'), ID, `PUT /api/channels/${ID} channel-xml`],
      ['create-channel', channel('x'), undefined, 'POST /api/channels channel-xml'],
      [
        'update-code-template',
        `{"codeTemplate":{"id":"${TEMPLATE}"}}`,
        TEMPLATE,
        `PUT /api/codeTemplates/${TEMPLATE} code-template-xml`,
      ],
      [
        'update-global-scripts',
        '{"map":null}',
        undefined,
        'PUT /api/server/globalScripts global-scripts-xml',
      ],
      [
        'update-configuration-map',
        '{"map":{"entry":[]}}',
        undefined,
        'PUT /api/server/configurationMap configuration-map-xml',
      ],
    ] as [DefinitionWriteCall, string, string | undefined, string][]) {
      const e = engine(undefined);
      const answer = await sendDefinition(e, { call, ...(id === undefined ? {} : { id }) }, json, {
        maxBytes: MAX,
        startEdit: START_EDIT,
      });
      expect(e.calls.map((s) => `${s.method} ${s.path} ${s.body?.kind}`)).toEqual([expected]);
      expect(e.calls[0]?.query).toEqual(
        call === 'update-channel' ? { startEdit: START_EDIT } : undefined,
      );
      expect(e.calls[0]?.body?.text.startsWith('<')).toBe(true);
      // `sent` is the XML sent, as a read gives it back.
      expect(answer.sent).toBe(definitionXmlToJson(e.calls[0]?.body?.text ?? '', BIG));
    }
  });

  it('sends nothing for a definition that cannot be written, a wrong root or a wrong id', async () => {
    for (const [target, json, code] of [
      [{ call: 'update-channel', id: ID }, channel(`${MARKER}\u0001`), 'forbidden_character'],
      [{ call: 'update-channel', id: ID }, `not json ${MARKER}`, 'bad_definition'],
      [{ call: 'update-channel', id: ID }, `{"codeTemplate":{"id":"${MARKER}"}}`, 'bad_definition'],
      [{ call: 'update-channel' }, channel('x'), 'bad_definition'],
      [{ call: 'update-channel', id: 'not-a-uuid' }, channel('x'), 'bad_definition'],
      [{ call: 'create-channel', id: ID }, channel('x'), 'bad_definition'],
      [{ call: 'update-global-scripts' }, `{"Deploy":"${MARKER}"}`, 'bad_definition'],
      [{ call: 'update-configuration-map' }, channel('x'), 'bad_definition'],
    ] as const) {
      const e = engine(undefined);
      const error = await sendDefinition(e, target, json, { maxBytes: MAX }).catch(
        (x: unknown) => x,
      );
      expect(error, json.slice(0, 30)).toBeInstanceOf(DefinitionWriteError);
      expect((error as DefinitionWriteError).code).toBe(code);
      expect((error as Error).message).not.toContain(MARKER);
      expect(e.calls).toEqual([]);
    }
    const e = engine(undefined);
    await expect(
      sendDefinition(e, { call: 'update-channel', id: ID }, channel('x'.repeat(200)), {
        maxBytes: 300,
      }),
    ).rejects.toMatchObject({ code: 'too_large' });
    expect(e.calls).toEqual([]);
  });
});

describe('the allow-list: the five definition writes take XML and nothing else', () => {
  const gate = new RuntimeAllowList();
  it('each call is on the list with its XML body kind, a JSON answer and no query but startEdit', () => {
    for (const [id, spec] of Object.entries(DEFINITION_WRITE_CALLS)) {
      const entry = runtimeCalls().find((call) => call.id === id);
      expect(entry, id).toMatchObject({
        method: spec.method,
        body: spec.kind,
        query: id === 'update-channel' ? { startEdit: '{startEdit}' } : {},
        accept: 'application/json',
      });
      expect(spec.kind.endsWith('-xml'), id).toBe(true);
      const request = {
        method: spec.method,
        path: spec.path.replace('{id}', ID),
        ...(id === 'update-channel' ? { query: { startEdit: START_EDIT } } : {}),
      };
      expect(gate.check({ ...request, body: { kind: spec.kind, text: '<a/>' } }).id).toBe(id);
      // Never as JSON, never with a query, never without a body.
      for (const refused of [
        { ...request, body: { kind: 'channel-json' as unknown as 'channel-xml', text: '{}' } },
        { ...request, body: { kind: spec.kind, text: '<a/>' }, query: { override: 'true' } },
        request,
      ]) {
        expect(() => gate.check(refused), `${id} ${JSON.stringify(refused)}`).toThrow(
          RuntimeAllowListError,
        );
      }
    }
  });

  it('no path or verb was added, and one query: startEdit of the channel update (M35)', () => {
    const writes = runtimeCalls()
      .filter((call) => Object.keys(DEFINITION_WRITE_CALLS).includes(call.id))
      .map((call) => `${call.method} ${call.path} ${JSON.stringify(call.query)}`);
    expect(writes).toEqual([
      'PUT /api/channels/{channelId} {"startEdit":"{startEdit}"}',
      'PUT /api/codeTemplates/{codeTemplateId} {}',
      'PUT /api/server/globalScripts {}',
      'PUT /api/server/configurationMap {}',
      'POST /api/channels {}',
    ]);
  });
});

describe('storedDiffers', () => {
  const a =
    '{"channel":{"id":"x","revision":4,"description":"café","exportData":{"metadata":{"lastModified":{"time":1}}},"list":[1,2]}}';
  it('ignores what the engine itself sets, and the order of keys', () => {
    expect(
      storedDiffers(
        'channel',
        a,
        '{"channel":{"description":"café","id":"x","revision":5,"list":[1,2],"exportData":{"metadata":{"lastModified":{"time":2},"userId":1}}}}',
      ),
    ).toBe(false);
    expect(
      storedDiffers(
        'code_template',
        '{"codeTemplate":{"id":"x","revision":1,"lastModified":{"time":1},"properties":{"code":"a"}}}',
        '{"codeTemplate":{"id":"x","revision":2,"lastModified":{"time":9},"properties":{"code":"a"}}}',
      ),
    ).toBe(false);
  });
  it('finds another text, a missing field, another order of a list, and text that is not JSON', () => {
    for (const stored of [
      a.replace('café', 'caf?'),
      a.replace(',"description":"café"', ''),
      a.replace('[1,2]', '[2,1]'),
      a.replace('"id":"x"', '"id":"x","extra":1'),
      'not json',
      '[]',
    ]) {
      expect(storedDiffers('channel', a, stored), stored.slice(0, 50)).toBe(true);
    }
    // A template's last modified time is the engine's; a channel has no such field to skip.
    expect(
      storedDiffers('channel', '{"channel":{"lastModified":1}}', '{"channel":{"lastModified":2}}'),
    ).toBe(true);
  });
});

describe('the read back after a write', () => {
  const TEXT = 'café – “made up” \u{1F44D}';

  it('a rollback and an update: what the engine stored is what was sent', async () => {
    const e = engine(channel('before'));
    await expect(runChannelRollback(e, ID, channel(TEXT, 1), LIMITS, 4)).resolves.toEqual({
      updated: true,
      revision: 4,
    });
    expect(e.calls.map((s) => s.method)).toEqual(['GET', 'PUT', 'GET']);
    const after = await runBackup(e, 'backup.channel', { channel_id: ID }, LIMITS);
    expect(after.revision).toBe(5);
    expect(JSON.parse(after.definition).channel.description).toBe(TEXT);
  });

  it('a channel write carries the last modified time by the engine’s own clock', async () => {
    const DATE = 'Tue, 22 Dec 2026 14:00:07 GMT';
    const at = async (headers: { date: string } | undefined) => {
      const e = engine(channel('before'));
      const clocked = {
        call: async (spec: RequestSpec) => ({
          ...(await e.call(spec)),
          ...(headers === undefined ? {} : { headers }),
        }),
      };
      await runChannelRollback(clocked, ID, channel(TEXT, 1), LIMITS, 4);
      return e.writes()[0]?.body?.text ?? '';
    };
    expect(await at({ date: DATE })).toContain(
      `<lastModified><time>${Date.parse(DATE)}</time><timezone>UTC</timezone></lastModified>`,
    );
    // M35: a definition without the metadata gets it, or the engine would store no time.
    for (const exportData of [undefined, null, '', { metadata: null }]) {
      const bare = JSON.stringify({ channel: { id: ID, revision: 1, exportData } });
      const xml = definitionJsonToXml(bare, MAX, { modifiedAt: 5 });
      expect(xml.replace(/\s*\n\s*/g, '')).toContain(
        '<exportData><metadata><enabled>true</enabled><lastModified><time>5</time>' +
          '<timezone>UTC</timezone></lastModified></metadata></exportData>',
      );
    }
    // Without the header nothing is made up: the time of the definition stays.
    expect(await at(undefined)).toContain('<lastModified><time>1</time>');
    expect(await at({ date: 'made-up text' })).toContain('<lastModified><time>1</time>');
  });

  it('a save or rollback whose answer is lost or a 5xx is not known, never refused', async () => {
    const answers: [string, () => Promise<{ status: number; body: string }>][] = [
      ['save_unverified', () => Promise.reject(new Error('made-up lost connection'))],
      ['save_unverified', () => Promise.resolve({ status: 503, body: '' })],
      // The control: the engine's own refusal.
      ['engine_error', () => Promise.resolve({ status: 400, body: '' })],
    ];
    for (const [code, answer] of answers) {
      const lost = () => {
        const e = engine(channel('before'));
        return { call: (spec: RequestSpec) => (spec.method === 'GET' ? e.call(spec) : answer()) };
      };
      await expect(
        runChannelRollback(lost(), ID, channel(TEXT, 1), LIMITS, 4),
      ).rejects.toMatchObject({ code });
      await expect(runChannelSave(lost(), ID, channel(TEXT, 4), LIMITS, 4)).rejects.toMatchObject({
        code,
      });
    }
  });

  it('a rollback the engine stored differently ends stored_differs, and nothing is written again', async () => {
    const e = engine(channel('before'), damaged);
    const error = await runChannelRollback(e, ID, channel(TEXT, 1), LIMITS, 4).catch(
      (x: unknown) => x,
    );
    expect(error).toBeInstanceOf(RollbackError);
    expect((error as RollbackError).code).toBe('stored_differs');
    expect((error as Error).message).toBe('rollback: stored_differs');
    expect(e.writes()).toHaveLength(1);
    expect(e.calls.map((s) => s.method)).toEqual(['GET', 'PUT', 'GET']);
  });

  it('a code template update is read back the same way', async () => {
    const template = (code: string, revision: number): string =>
      JSON.stringify({
        codeTemplate: { id: TEMPLATE, revision, lastModified: { time: 1 }, properties: { code } },
      });
    const target = { kind: 'code_template' as const, id: TEMPLATE };
    const good = engine(template('old', 2));
    await expect(
      runDefinitionUpdate(good, target, template(TEXT, 2), LIMITS, 2),
    ).resolves.toMatchObject({
      updated: true,
    });
    const bad = engine(template('old', 2), damaged);
    await expect(
      runDefinitionUpdate(bad, target, template(TEXT, 2), LIMITS, 2),
    ).rejects.toMatchObject({
      code: 'stored_differs',
    });
    expect(bad.writes()).toHaveLength(1);
  });

  it('an import is read back the same way', async () => {
    const definition = JSON.stringify({
      channel: {
        id: ID,
        name: 'Made-up import',
        description: TEXT,
        sourceConnector: { metaDataId: 0 },
      },
    });
    const good = engine(undefined);
    await expect(runChannelImport(good, ID, definition)).resolves.toEqual({ created: true });
    expect(good.calls.map((s) => s.method)).toEqual(['GET', 'POST', 'GET']);
    const bad = engine(undefined, damaged);
    const error = await runChannelImport(bad, ID, definition).catch((x: unknown) => x);
    expect(error).toBeInstanceOf(ImportError);
    expect((error as ImportError).code).toBe('stored_differs');
    expect(bad.writes()).toHaveLength(1);
  });

  it('the global scripts and the configuration map are read back by their full digest', async () => {
    const scripts = (deploy: string): string =>
      JSON.stringify({
        map: {
          entry: [
            { string: ['Deploy', deploy] },
            { string: ['Undeploy', 'return;'] },
            { string: ['Preprocessor', 'return message;'] },
            { string: ['Postprocessor', 'return;'] },
          ],
        },
      });
    const before = scripts('return;');
    const expected = settingsSha256('global_scripts', before);
    const good = engine(before);
    await expect(
      runSettingsRollback(good, 'global_scripts', scripts(`/* ${TEXT} */`), expected, LIMITS),
    ).resolves.toMatchObject({ updated: true });
    expect(good.calls.map((s) => s.method)).toEqual(['GET', 'PUT', 'GET']);
    const bad = engine(before, damaged);
    const error = await runSettingsRollback(
      bad,
      'global_scripts',
      scripts(`/* ${TEXT} */`),
      expected,
      LIMITS,
    ).catch((x: unknown) => x);
    expect(error).toBeInstanceOf(SettingsError);
    expect((error as SettingsError).code).toBe('stored_differs');
    expect(bad.writes()).toHaveLength(1);

    const current = parseGlobalScripts(JSON.parse(before));
    const update = engine(before, damaged);
    await expect(
      runSettingsUpdate(
        update,
        { kind: 'global_scripts', scripts: { ...current, deploy: `/* ${TEXT} */` } },
        {
          sha256: globalScriptsSha256(current),
          viewSha256: (await import('../src/index')).globalScriptsViewSha256(current),
        },
        LIMITS,
      ),
    ).rejects.toMatchObject({ code: 'stored_differs' });
    expect(update.writes()).toHaveLength(1);
  });

  it('a character XML forbids is refused before any request, with its own code', async () => {
    const e = engine(channel('before'));
    await expect(
      runChannelRollback(e, ID, channel(`${MARKER}\u0001`, 1), LIMITS, 4),
    ).rejects.toMatchObject({
      code: 'forbidden_character',
    });
    const imported = engine(undefined);
    await expect(
      runChannelImport(
        imported,
        ID,
        JSON.stringify({
          channel: { id: ID, name: 'n', description: '\u0001', sourceConnector: {} },
        }),
      ),
    ).rejects.toMatchObject({ code: 'forbidden_character' });
    const settings = engine('{"map":null}');
    await expect(
      runSettingsRollback(
        settings,
        'global_scripts',
        '{"map":{"entry":[{"string":["Deploy","\\u0001"]}]}}',
        'ab'.repeat(32),
        LIMITS,
      ),
    ).rejects.toMatchObject({ code: 'forbidden_character' });
    expect([...e.calls, ...imported.calls, ...settings.calls]).toEqual([]);
  });

  it('the two new codes travel as the nearest code the wire protocol has', () => {
    expect(wireFailureCode('stored_differs')).toBe('bad_answer');
    expect(wireFailureCode('forbidden_character')).toBe('bad_definition');
    // M20 U8b: only a person's save reads "not known whether it was saved".
    expect(wireFailureCode('save_unverified')).toBe('engine_error');
    for (const code of [
      'engine_error',
      'not_found',
      'bad_answer',
      'bad_definition',
      'placeholder_unknown',
    ]) {
      expect(wireFailureCode(code)).toBe(code);
    }
  });
});

describe('no source file sends a definition as JSON', () => {
  const SRC = path.join(import.meta.dirname, '..', 'src');
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      const full = path.join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (name.endsWith('.ts') && !name.endsWith('.test.ts')) files.push(full);
    }
  };
  walk(SRC);
  const relative = (file: string): string => path.relative(SRC, file).split(path.sep).join('/');
  const naming = (pattern: RegExp): string[] =>
    files
      .filter((file) => pattern.test(readFileSync(file, 'utf8')))
      .map(relative)
      .sort();

  /**
   * No exception is left: `channel-save.ts` (the editor's save, PR #305) calls `sendDefinition`
   * since its XML fix round, and the `channel-json` name is gone from the `BodyKind` type.
   */
  const KNOWN_JSON_WRITERS: string[] = [];

  it('no file names a JSON body kind of the five calls', () => {
    const found = naming(
      /'(?:channel|code-template|global-scripts|configuration-map)-json'/,
    ).filter((file) => !KNOWN_JSON_WRITERS.includes(file));
    expect(found).toEqual([]);
  });

  it('only the write helper names an XML body kind of the five calls in a request', () => {
    // runtime-allowlist.ts, allowlist.ts and client.ts declare the kinds; probe.ts is the M1
    // probe, with its own allow-list and its own made-up channel.
    expect(naming(/'(?:channel|code-template|global-scripts|configuration-map)-xml'/)).toEqual([
      'allowlist.ts',
      'client.ts',
      'probe.ts',
      'runtime-allowlist.ts',
      'writes/definition-write.ts',
    ]);
  });

  it('only the write helper builds a request with a body for the five paths', () => {
    // Any `body: {` in a request spec outside the helper: the login form, a control's map, the
    // certificate store. None of them is a definition.
    const senders = files
      .filter((file) => /body:\s*\{\s*kind:/.test(readFileSync(file, 'utf8')))
      .map(relative)
      .filter((file) => !KNOWN_JSON_WRITERS.includes(file))
      .sort();
    // M20 U7b: message-writes.ts sends a person's message as text (`message-text-utf8`), to
    // `/messages` and nowhere else: not a definition. M20 U7c: and one imported message as
    // XML (`message-xml`), to `/messages/_import` and nowhere else: not a definition either.
    // M20 U8c: server-settings.ts sends the changed named fields as XML (`server-settings-xml`)
    // to `/server/settings` and nowhere else: not a definition, and never as JSON.
    // M20 U8c: engine-alerts.ts sends one alert as XML (`engine-alert-xml`) to `/alerts` and
    // `/alerts/{id}` and nowhere else: not a definition, and never as JSON.
    // M32 R1: plugin-calls.ts sends one signed rule set (`plugin-rules-json`) to the Fivo
    // plugin's `/rules` and nowhere else: not a definition.
    expect(senders).toEqual([
      'client.ts',
      'engine-alerts.ts',
      'message-writes.ts',
      'plugin-calls.ts',
      'probe.ts',
      'server-settings.ts',
      'session.ts',
      'writes/definition-write.ts',
    ]);
    expect(
      [
        ...readFileSync(path.join(SRC, 'message-writes.ts'), 'utf8').matchAll(
          /body:\s*\{\s*kind:\s*'([a-z0-9-]+)'/g,
        ),
      ].map((match) => match[1]),
    ).toEqual(['message-text-utf8', 'message-xml']);
    for (const file of ['client.ts', 'session.ts']) {
      const kinds = [
        ...readFileSync(path.join(SRC, file), 'utf8').matchAll(/body:\s*\{\s*kind:\s*'([a-z-]+)'/g),
      ].map((match) => match[1]);
      expect(
        kinds.every((kind) =>
          ['login-form', 'connector-map-xml', 'tls-store-json'].includes(kind ?? ''),
        ),
        file,
      ).toBe(true);
    }
  });
});
