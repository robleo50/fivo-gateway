import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  channelCodeOf,
  configurationValues,
  globalScripts,
  linkedTemplates,
  placeKey,
  readChannelCode,
  templateSet,
} from '../src/code';
import type { CodeUses, SharedCode, StepInput } from '../src/code';
import { DefinitionXmlError, definitionXmlToJson, definitionXmlToTree } from '../src/index';
import type { XmlNode } from '../src/index';
import { said } from './code-uses.helpers';
import { definitionXmlOf } from './helpers/definition-xml';

// M35 O2, task 2.2: from the engine's own definition to what the script reader takes. The
// recorded definitions of Mirth 4.5.2, and made-up ones in the same form.

const FIXTURES = path.join(import.meta.dirname, 'fixtures');
const RECORDED = path.join(FIXTURES, 'definition-xml-4.5.2');
const MAX = 16 * 1024 * 1024;
const NOTHING: SharedCode = { templates: [], globalScripts: [] };
type Json = Record<string, unknown>;

const xmlOf = (name: string): string =>
  gunzipSync(readFileSync(path.join(RECORDED, `${name}.xml.gz`))).toString('utf8');
const tree = (xml: string): XmlNode => definitionXmlToTree(xml, MAX);
const jsonFile = (folder: string, name: string): Json =>
  JSON.parse(readFileSync(path.join(FIXTURES, folder, name), 'utf8')) as Json;
function codeOf(root: XmlNode, shared: SharedCode = NOTHING) {
  const code = channelCodeOf(root, shared);
  if (code === undefined) throw new Error('not a channel');
  return code;
}
const read = (root: XmlNode, shared?: SharedCode): CodeUses =>
  readChannelCode(codeOf(root, shared));
const states = (uses: CodeUses): string[] =>
  uses.scripts.map(
    (one) =>
      `${placeKey(one.place)} ${one.state}${one.reason === undefined ? '' : ` ${one.reason}`}${one.on ? '' : ' off'}`,
  );

// --- An independent count of the script places: a plain walk over the text of the XML ------

/** Every element with text, with its path; nothing of the adapter or the parser is used. */
function leaves(xml: string): { path: string[]; text: string }[] {
  const out: { path: string[]; text: string }[] = [];
  const open: string[] = [];
  for (const m of xml.matchAll(/<(\/?)([\w.-]+)((?:\s[^<>]*?)?)(\/?)>([^<]*)/g)) {
    const [, end, name = '', attributes = '', empty, text = ''] = m;
    if (end === '/') open.pop();
    else if (empty !== '/') {
      const type = /class="([^"]+)"/.exec(attributes)?.[1];
      open.push(type === undefined ? name : `${name}|${type}`);
      if (text.trim() !== '') out.push({ path: [...open], text });
    }
  }
  return out;
}
const STEP = /^com\.mirth\.connect\.(?:plugins\.[\w.]+(?:Step|Rule)|model\.Iterator(?:Step|Rule))$/;
/** How many places with code a definition has, by where the names of its fields stand. */
function countPlaces(xml: string): Record<string, number> {
  const count = { channel: 0, connector: 0, sql: 0, steps: 0 };
  const all = leaves(xml);
  const useScript = new Map<string, boolean>();
  const connectorOf = (at: number): string => {
    // The connector a leaf belongs to: how many metaDataIds of connectors came before it.
    let n = 0;
    for (let i = 0; i <= at; i += 1) {
      const p = all[i]?.path ?? [];
      if (p.at(-1) === 'metaDataId' && /onnector$/.test(p.at(-2) ?? '')) n += 1;
    }
    return String(n);
  };
  all.forEach((leaf, i) => {
    if (leaf.path.at(-1) === 'useScript') useScript.set(connectorOf(i), leaf.text === 'true');
  });
  all.forEach((leaf, i) => {
    const last = leaf.path.at(-1) ?? '';
    const parent = leaf.path.at(-2) ?? '';
    if (/^(?:deploy|undeploy|preprocessing|postprocessing)Script$/.test(last)) count.channel += 1;
    if (last === 'batchScript') count.channel += 1;
    if (last === 'script' && !STEP.test(parent)) count.connector += 1;
    if (/jdbc/.test(parent) && ['select', 'update', 'query'].includes(last)) {
      if (useScript.get(connectorOf(i)) === true) count.connector += 1;
      else count.sql += 1;
    }
    if (last === 'sequenceNumber' && STEP.test(parent)) count.steps += 1;
  });
  return count;
}
/** The same four numbers from the adapter and the reader. */
function foundPlaces(root: XmlNode): Record<string, number> {
  const { input } = codeOf(root);
  const steps = (list: readonly StepInput[]): number =>
    list.reduce((sum, one) => sum + 1 + steps(one.steps ?? []), 0);
  const sum = (of: (c: (typeof input.connectors)[number]) => number): number =>
    input.connectors.reduce((total, one) => total + of(one), 0);
  return {
    channel: input.scripts.length,
    connector: sum((c) => c.scripts.length),
    sql: sum(
      (c) =>
        [c.database?.statement, c.database?.afterStatement].filter((text) => (text ?? '') !== '')
          .length,
    ),
    steps: sum((c) => steps(c.rules) + steps(c.steps) + steps(c.responseSteps)),
  };
}

/** `channel.json` with each recorded receiver, and an HTTP listener with each authentication. */
function madeDefinitions(folder: string): [string, string][] {
  const base = jsonFile(folder, 'channel.json');
  const withSource = (change: (source: Json) => void): string => {
    const copy = structuredClone(base) as { channel: { sourceConnector: Json } };
    change(copy.channel.sourceConnector);
    return definitionXmlOf(copy);
  };
  const out: [string, string][] = [[`${folder}/channel`, definitionXmlOf(base)]];
  for (const [type, properties] of Object.entries(jsonFile(folder, 'receivers.json'))) {
    out.push([
      `${folder}/${type}`,
      withSource((source) => (source.properties = { '@class': type, ...(properties as Json) })),
    ]);
  }
  if (folder.endsWith('4.5.2')) {
    for (const [type, plugins] of Object.entries(jsonFile(folder, 'listener-auth.json'))) {
      const change = (source: Json): void => {
        source.properties = { ...(source.properties as Json), pluginProperties: plugins };
      };
      out.push([`${folder}/auth ${type}`, withSource(change)]);
    }
  }
  return out;
}
const recordedNames = readdirSync(RECORDED)
  .filter((name) => name.endsWith('.xml.gz') && name !== 'control-character.xml.gz')
  .map((name) => name.replace('.xml.gz', ''));
const everyDefinition: [string, string][] = [
  ...recordedNames.map((name): [string, string] => [name, xmlOf(name)]),
  ...madeDefinitions('channel-definition-4.5.2'),
];

describe('every script place of the recorded definitions is found', () => {
  it('finds as many as a plain walk over the text counts', () => {
    const lines: string[] = [];
    for (const [name, xml] of everyDefinition) {
      const counted = countPlaces(xml);
      const found = foundPlaces(tree(xml));
      const row = (count: Record<string, number>): string => Object.values(count).join(' ');
      lines.push(`${name.padEnd(62)} ${row(counted).padEnd(12)} ${row(found)}`);
      expect(found, name).toEqual(counted);
    }
    process.stdout.write(
      `\n[code places] channel, connector, sql, steps: counted, then found\n${lines.join('\n')}\n`,
    );
    expect(everyDefinition.length).toBe(42);
  });

  it('the walk finds a place more when one is added: it can fail', () => {
    const xml = xmlOf('one-destination');
    const more = xml.replace(/<deployScript\/>|<deployScript>[^<]*<\/deployScript>/, (was) =>
      was.endsWith('/>') ? '<deployScript>return 1;</deployScript>' : '<deployScript/>',
    );
    expect(countPlaces(more)).not.toEqual(countPlaces(xml));
  });

  it('gives an answer for every place, each place once', () => {
    for (const [name, xml] of everyDefinition) {
      const keys = read(tree(xml)).scripts.map((one) => placeKey(one.place));
      expect(new Set(keys).size, name).toBe(keys.length);
      expect(keys.length, name).toBeGreaterThan(0);
    }
  });

  it('names what each authentication of a listener is', () => {
    const said = madeDefinitions('channel-definition-4.5.2')
      .filter(([name]) => name.includes(' '))
      .map(([name, xml]) => [
        name.split(' ')[1],
        states(read(tree(xml))).filter((line) => line.startsWith('connector_script:0')),
      ]);
    expect(Object.fromEntries(said)).toEqual({
      NONE: [],
      BASIC: [],
      DIGEST: [],
      JAVASCRIPT: ['connector_script:0: no_use'],
      CUSTOM: ['connector_script:0: not_read unknown_class'],
      OAUTH2_VERIFICATION: [],
    });
  });
});

describe('the order of the steps', () => {
  it('is the order of the XML; the engine’s JSON form groups the steps by class', () => {
    const xml = xmlOf('every-step-and-rule');
    const steps = codeOf(tree(xml)).input.connectors[0]?.steps ?? [];
    expect(steps.map((one) => one.type)).toEqual([
      ...['script', 'mapper', 'expressions', 'expressions', 'expressions', 'xslt'],
      ...['external_script', 'expressions', 'expressions', 'expressions', 'iterator'],
    ]);
    // The recorded numbers agree with the places in the list.
    const elements = tree(xml)
      .children.find((one) => one.name === 'sourceConnector')
      ?.children.find((one) => one.name === 'transformer')?.children[0];
    expect(
      elements?.children.map((one) => one.children.find((c) => c.name === 'sequenceNumber')?.text),
    ).toEqual(steps.map((one) => String(one.number)));
  });

  it('two classes in turns: a value set between two scripts is followed by its place', () => {
    const js = (sequence: number, script: string): string =>
      `<com.mirth.connect.plugins.javascriptstep.JavaScriptStep version="4.5.2"><name>s</name><sequenceNumber>${sequence}</sequenceNumber><enabled>true</enabled><script>${script}</script></com.mirth.connect.plugins.javascriptstep.JavaScriptStep>`;
    const map = (sequence: number, value: string): string =>
      `<com.mirth.connect.plugins.mapper.MapperStep version="4.5.2"><name>m</name><sequenceNumber>${sequence}</sequenceNumber><enabled>true</enabled><variable>place</variable><mapping>'${value}'</mapping><defaultValue/><replacements/><scope>CHANNEL</scope></com.mirth.connect.plugins.mapper.MapperStep>`;
    const xml = madeChannel({
      steps:
        js(0, 'var a = 1;') +
        map(1, '192.0.2.10') +
        js(2, `new java.net.Socket($c('place'), 6661);`),
    });
    const result = read(tree(xml));
    expect(result.uses.map((use) => use.place.step)).toEqual([[2]]);
    expect(result.uses[0]?.address).toMatchObject({ host: '192.0.2.10', port: 6661 });
    // The JSON form has both scripts under one name, before the mapper.
    expect(definitionXmlToJson(xml, MAX)).toMatch(/JavaScriptStep":\[.*MapperStep":/);
  });
});

// --- Made-up channels in the engine's form ---------------------------------------------------

const SOCKET = (host: string): string => `new java.net.Socket('${host}', 6661);`;
interface Made {
  steps?: string;
  rules?: string;
  responseSteps?: string;
  /** The destination's properties. */
  properties?: string;
  destinationOn?: boolean;
  source?: string;
  batch?: string;
  processBatch?: boolean;
  attachment?: string;
  more?: string;
}
const CONNECTORS = 'com.mirth.connect.connectors.';
function madeChannel(made: Made = {}): string {
  const list = (tag: string, steps = ''): string =>
    `<${tag} version="4.5.2">${steps === '' ? '<elements/>' : `<elements>${steps}</elements>`}</${tag}>`;
  return `<channel version="4.5.2">
  <id>0B0B0B0B-0000-4000-8000-000000000001</id><nextMetaDataId>3</nextMetaDataId><name>made-up</name>
  <description>a description is no script</description><revision>4</revision>
  <sourceConnector version="4.5.2"><metaDataId>0</metaDataId><name>sourceConnector</name>
    <properties class="${CONNECTORS}${made.source ?? 'vm.VmReceiverProperties'}" version="4.5.2">
      <pluginProperties/>
      <sourceConnectorProperties version="4.5.2"><processBatch>${made.processBatch ?? false}</processBatch></sourceConnectorProperties>
    </properties>
    <transformer version="4.5.2"><elements/>
      <inboundProperties class="made.up" version="4.5.2">${made.batch ?? ''}</inboundProperties></transformer>
    ${list('filter')}<transportName>x</transportName><mode>SOURCE</mode><enabled>true</enabled></sourceConnector>
  <destinationConnectors><connector version="4.5.2"><metaDataId>2</metaDataId><name>Destination 2</name>
    ${made.properties ?? `<properties class="${CONNECTORS}vm.VmDispatcherProperties" version="4.5.2"><pluginProperties/></properties>`}
    ${list('transformer', made.steps)}${list('responseTransformer', made.responseSteps)}${list('filter', made.rules)}
    <transportName>x</transportName><mode>DESTINATION</mode><enabled>${made.destinationOn ?? true}</enabled></connector></destinationConnectors>
  <preprocessingScript/><postprocessingScript/><deployScript/><undeployScript/>
  <properties version="4.5.2"><attachmentProperties version="4.5.2">${made.attachment ?? '<type>None</type><properties/>'}</attachmentProperties></properties>
  ${made.more ?? ''}<exportData><scriptOfExport>kept out</scriptOfExport></exportData>
</channel>`;
}
const element = (name: string, inside: string, on = true): string =>
  `<${name} version="4.5.2"><name>x</name><sequenceNumber>0</sequenceNumber><enabled>${on}</enabled>${inside}</${name}>`;
const jsStep = (script: string, on = true): string =>
  element(
    'com.mirth.connect.plugins.javascriptstep.JavaScriptStep',
    `<script>${script}</script>`,
    on,
  );
const jsRule = (script: string, on = true): string =>
  element(
    'com.mirth.connect.plugins.javascriptrule.JavaScriptRule',
    `<script>${script}</script>`,
    on,
  );
const each = (kind: 'Step' | 'Rule', children: string, on = true): string =>
  element(
    `com.mirth.connect.model.Iterator${kind}`,
    `<properties class="com.mirth.connect.model.Iterator${kind}Properties"><target>msg['OBX']</target><indexVariable>i</indexVariable><prefixSubstitutions><string>msg['OBX']</string></prefixSubstitutions><children>${children}</children></properties>`,
    on,
  );
const lines = (uses: CodeUses): string[] =>
  uses.uses.map((use) => `${placeKey(use.place)} ${said(use)}`);

describe('what is switched off', () => {
  it('a use in a switched-off destination, rule and step, and in an iterator', () => {
    const uses = read(
      tree(
        madeChannel({
          rules: jsRule(SOCKET('192.0.2.1'), false) + jsRule(SOCKET('192.0.2.2')),
          steps:
            jsStep(SOCKET('192.0.2.3'), false) +
            each(
              'Step',
              jsStep(SOCKET('192.0.2.4')) + each('Step', jsStep('') + jsStep(SOCKET('192.0.2.5'))),
            ) +
            each('Step', jsStep(SOCKET('192.0.2.6')), false),
          responseSteps: each('Step', jsStep(SOCKET('192.0.2.7'), false)),
        }),
      ),
    );
    const found = uses.uses.map((use) => [use.address.host, use.place.step, use.on]);
    expect(found).toEqual([
      ['192.0.2.1', [0], false],
      ['192.0.2.2', [1], true],
      ['192.0.2.3', [0], false],
      ['192.0.2.4', [1, 0], true],
      ['192.0.2.5', [1, 1, 1], true],
      ['192.0.2.6', [2, 0], false],
      ['192.0.2.7', [0, 0], false],
    ]);
  });

  it('everything of a switched-off destination is off', () => {
    const uses = read(
      tree(
        madeChannel({
          destinationOn: false,
          steps: jsStep(SOCKET('192.0.2.3')),
          properties: `<properties class="${CONNECTORS}js.JavaScriptDispatcherProperties"><script>${SOCKET('192.0.2.8')}</script></properties>`,
        }),
      ),
    );
    expect(uses.uses.map((use) => use.on)).toEqual([false, false]);
    expect(uses.scripts.every((one) => !one.on)).toBe(true);
  });
});

describe('what is not known is said', () => {
  it('a step, a rule and a connector of a class nobody knows are not read', () => {
    const uses = read(
      tree(
        madeChannel({
          steps: element('test.example.OtherStep', '<script>x</script>') + jsStep('var a = 1;'),
          rules: element('test.example.OtherRule', ''),
          properties:
            '<properties class="test.example.OtherDispatcherProperties"><host>h</host></properties>',
        }),
      ),
    );
    expect(states(uses).sort()).toEqual([
      'connector_script:2: not_read unknown_class',
      'filter:2:0 not_read unknown_step',
      'transformer:2:0 not_read unknown_step',
      'transformer:2:1 no_use',
    ]);
  });

  it('a script in a place this file does not know is not read', () => {
    const plugin = `<properties class="${CONNECTORS}tcp.TcpDispatcherProperties"><pluginProperties><test.example.PluginProperties><checkScript>return 1;</checkScript></test.example.PluginProperties></pluginProperties></properties>`;
    expect(states(read(tree(madeChannel({ properties: plugin }))))).toEqual([
      'connector_script:2: not_read unknown_class',
    ]);
    expect(states(read(tree(madeChannel({ more: '<cleanupScript>x</cleanupScript>' }))))).toEqual([
      'connector_script:: not_read unknown_class',
    ]);
  });

  it('a script that is no plain text, and a destination without a number', () => {
    const odd = `<properties class="${CONNECTORS}js.JavaScriptDispatcherProperties"><script><part>a</part></script></properties>`;
    expect(states(read(tree(madeChannel({ properties: odd }))))).toEqual([
      'connector_script:2: not_read not_readable',
    ]);
    const xml = madeChannel({ steps: jsStep('var a = 1;') }).replace(
      '<metaDataId>2<',
      '<metaDataId>x<',
    );
    expect(states(read(tree(xml)))).toEqual(['connector_script:: not_read unknown_class']);
  });

  it('attachment handlers: none, a script, a class', () => {
    const own = (inside: string) => states(read(tree(madeChannel({ attachment: inside }))));
    expect(own('<type>Regex</type><properties/>')).toEqual([]);
    expect(own('<type>Custom</type><className>test.example.H</className><properties/>')).toEqual([
      'attachment:: not_read unknown_class',
    ]);
    const script = `<type>JavaScript</type><properties class="linked-hash-map"><entry><string>javascript.script</string><string>${SOCKET('192.0.2.9')}</string></entry></properties>`;
    expect(lines(read(tree(madeChannel({ attachment: script }))))).toEqual([
      expect.stringMatching(/^attachment:: network \S+ 192\.0\.2\.9:6661/),
    ]);
  });

  it('a batch script is on only when the source cuts batches with it', () => {
    const batch = (type: string): string =>
      `<batchProperties class="made.up"><splitType>${type}</splitType><batchScript>${SOCKET('192.0.2.9')}</batchScript></batchProperties>`;
    const on = (made: Made) => read(tree(madeChannel(made))).uses.map((use) => use.on);
    expect(on({ batch: batch('JavaScript'), processBatch: true })).toEqual([true]);
    expect(on({ batch: batch('JavaScript') })).toEqual([false]);
    expect(on({ batch: batch('MSH_Segment'), processBatch: true })).toEqual([false]);
  });
});

describe('a database connector', () => {
  it('without the field that says script or statement, it is not read', () => {
    // The hand-made 4.0.1 fixture has a Database Reader like that; a recorded one never.
    const [, xml = ''] =
      madeDefinitions('channel-definition-4.0.1').find(([name]) =>
        /jdbc\.\w*Receiver/.test(name),
      ) ?? [];
    expect(states(read(tree(xml)))).toContain('connector_script:0: not_read not_readable');
  });

  const reader = (fields: string): string =>
    madeChannel().replace(
      /<properties class="[^"]*vm\.VmReceiverProperties"[\s\S]*?<\/properties>/,
      `<properties class="${CONNECTORS}jdbc.DatabaseReceiverProperties"><driver>org.postgresql.Driver</driver><url>jdbc:postgresql://192.0.2.10:5432/results</url><username>nobody</username><password>nothing</password>${fields}</properties>`,
    );
  it('gives the address, the driver and the statements, and nothing else', () => {
    const { input } = codeOf(
      tree(
        reader(
          '<useScript>false</useScript><select>SELECT a FROM orders</select><update>UPDATE orders SET a = 1</update><updateMode>1</updateMode>',
        ),
      ),
    );
    expect(input.connectors[0]?.database).toEqual({
      url: 'jdbc:postgresql://192.0.2.10:5432/results',
      driver: 'org.postgresql.Driver',
      statement: 'SELECT a FROM orders',
      afterStatement: 'UPDATE orders SET a = 1',
      afterStatementOn: false,
    });
    expect(JSON.stringify(input)).not.toMatch(/nobody|nothing/);
  });
  it('set to JavaScript: its fields are scripts and its address is not given', () => {
    const { input } = codeOf(
      tree(
        reader(
          `<useScript>true</useScript><select>${SOCKET('192.0.2.1')}</select><update>return;</update><updateMode>3</updateMode>`,
        ),
      ),
    );
    expect(input.connectors[0]?.database).toBeUndefined();
    expect(input.connectors[0]?.scripts.map((one) => [one.kind, one.on])).toEqual([
      ['connector_script', true],
      ['after_script', true],
    ]);
  });
});

describe('a mapper', () => {
  const mapper = (more: string): string =>
    element(
      'com.mirth.connect.plugins.mapper.MapperStep',
      `<variable>place</variable><mapping>'192.0.2.10'</mapping><defaultValue/>${more}`,
    );
  const uses = (more: string) =>
    read(
      tree(madeChannel({ steps: mapper(more) + jsStep(`new java.net.Socket($c('place'), 1);`) })),
    ).uses[0];
  it('its value is followed, and not when a replacement changes it', () => {
    expect(uses('<replacements/><scope>CHANNEL</scope>')?.address.host).toBe('192.0.2.10');
    const pair =
      '<replacements><org.apache.commons.lang3.tuple.ImmutablePair><left class="string">/1/</left><right class="string">"2"</right></org.apache.commons.lang3.tuple.ImmutablePair></replacements>';
    expect(uses(`${pair}<scope>CHANNEL</scope>`)?.address.host).toBeUndefined();
  });
});

describe('what channels share', () => {
  const settings = (name: string): XmlNode =>
    tree(readFileSync(path.join(FIXTURES, 'settings-xml-4.5.2', name), 'utf8'));
  const list = (template: XmlNode): XmlNode => ({
    name: 'list',
    attributes: {},
    children: [template],
    text: '',
  });

  it('the recorded libraries, template, global scripts and configuration map', () => {
    const set = templateSet(
      settings('code-template-libraries.xml'),
      list(settings('code-template.xml')),
    );
    expect(set?.libraries[0]).toMatchObject({
      includeNewChannels: false,
      templateIds: ['0a000000-0000-4000-8000-0000000000c1'],
    });
    expect([...(set?.templates.values() ?? [])]).toEqual([
      expect.objectContaining({
        name: 'made-up recorded template',
        type: 'function',
        contexts: ['GLOBAL_DEPLOY', 'SOURCE_FILTER_TRANSFORMER'],
      }),
    ]);
    expect(
      globalScripts(settings('global-scripts.xml'))
        ?.map((one) => one.kind)
        .sort(),
    ).toEqual([
      ...['global_deploy', 'global_postprocessor', 'global_preprocessor', 'global_undeploy'],
    ]);
    // A port is text, whatever the engine's JSON form makes of it.
    expect(configurationValues(settings('configuration-map.xml'))?.get('made.up.port')).toBe(
      '8081',
    );
  });

  it('which libraries are linked: switched on, or takes new channels and is not switched off', () => {
    const library = (takesNew: boolean, on: string[], off: string[], id: string) => ({
      includeNewChannels: takesNew,
      enabledChannelIds: new Set(on),
      disabledChannelIds: new Set(off),
      templateIds: [id],
    });
    const template = (name: string) =>
      [name, { name, type: 'function', text: '', contexts: [] }] as const;
    const set = {
      libraries: [
        library(false, ['one'], [], 'a'),
        library(true, [], ['one'], 'b'),
        library(true, [], [], 'c'),
        library(false, [], [], 'd'),
        library(true, ['one'], ['one'], 'e'),
      ],
      templates: new Map(['a', 'b', 'c', 'd', 'e'].map(template)),
    };
    expect(linkedTemplates(set, 'ONE').map((one) => one.name)).toEqual(['a', 'c', 'e']);
    expect(linkedTemplates(set, 'two').map((one) => one.name)).toEqual(['b', 'c', 'e']);
  });

  it('a template whose text has another form makes the scripts it is linked to not read', () => {
    const template = tree(
      '<codeTemplate version="4.5.2"><id>t</id><name>odd</name><contextSet><delegate/></contextSet><properties class="x"><type>FUNCTION</type><code><a>1</a></code></properties></codeTemplate>',
    );
    const set = templateSet(
      { name: 'list', attributes: {}, children: [], text: '' },
      list(template),
    );
    const templates = [...(set?.templates.values() ?? [])];
    const uses = read(tree(madeChannel({ steps: jsStep('var a = 1;') })), {
      templates,
      globalScripts: [],
    });
    expect(states(uses)).toEqual(['transformer:2:0 not_read not_readable']);
  });

  it('answers of another form are no answer', () => {
    const odd = tree('<html><body>x</body></html>');
    expect(templateSet(odd, odd)).toBeUndefined();
    expect(globalScripts(odd)).toBeUndefined();
    expect(configurationValues(odd)).toBeUndefined();
    expect(channelCodeOf(odd, NOTHING)).toBeUndefined();
    expect(() => definitionXmlToTree('<a><b></a>', MAX)).toThrow(DefinitionXmlError);
  });
});

describe('the census of the fixture scripts', () => {
  it('counts the scripts that give uses, no use, and are not read', () => {
    const counts: Record<string, number> = { uses: 0, no_use: 0, not_read: 0 };
    const rows: string[] = [];
    for (const [name, xml] of everyDefinition) {
      for (const line of states(read(tree(xml)))) {
        const state = line.split(' ')[1] as string;
        counts[state] = (counts[state] ?? 0) + 1;
        rows.push(`CENSUS ${name} | ${line}`);
      }
    }
    process.stdout.write(
      `${rows.join('\n')}\nSCRIPT READER, census of the definitions: ${JSON.stringify(counts)}\n`,
    );
    expect(counts['no_use']).toBeGreaterThan(0);
  });
});
