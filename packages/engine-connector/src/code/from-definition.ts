import type { XmlNode } from '../reads/definition-xml';
import type { CodeUses, NotReadReason, ScriptKind, ScriptPlace, ScriptRead } from './result';
import { codeUsesInPieces } from './uses';
import type {
  ChannelScriptKind,
  CodeUsesInput,
  ConnectorInput,
  GlobalScriptKind,
  StepInput,
  TemplateInput,
} from './uses';

// From a stored definition to what the script reader takes (M35 O2, task 2.2,
// openspec/changes/topology-script-reader). Pure. The definition is the engine's own XML as a
// tree in the order of the document (`definitionXmlToTree`), unmasked: it stays in the memory of
// the gateway.
//
// Named fields only. A sample message (`inboundTemplate`, `outboundTemplate`), a user name and a
// password have no name here, so none is ever taken: not even to be dropped later. What this file does
// not know is said to be not read: a class of a step, a connector, an authenticator or an
// attachment handler, and any other field whose name says it holds a script.

const child = (node: XmlNode | undefined, name: string): XmlNode | undefined =>
  node?.children.find((one) => one.name === name);
const at = (node: XmlNode | undefined, ...path: string[]): XmlNode | undefined =>
  path.reduce<XmlNode | undefined>((one, name) => child(one, name), node);

/** The text of a field. Undefined: no such field, or not plain text (a list, a reference, a coding). */
function textOf(node: XmlNode | undefined): string | undefined {
  if (node === undefined || node.children.length > 0) return undefined;
  if ('reference' in node.attributes || 'encoding' in node.attributes) return undefined;
  return node.text;
}
const field = (node: XmlNode | undefined, name: string): string | undefined =>
  textOf(child(node, name));
const isBlank = (text: string | undefined): boolean => text === undefined || text.trim() === '';
/** A number the engine wrote: a metaDataId, a revision. */
const wholeNumber = (text: string | undefined): number | undefined =>
  text !== undefined && /^\d{1,9}$/.test(text) ? Number(text) : undefined;
/** On unless the definition says off, as the engine reads an old definition without the field. */
const isOn = (node: XmlNode): boolean => field(node, 'enabled') !== 'false';

const PLUGINS = 'com.mirth.connect.plugins.';
const CONNECTORS = 'com.mirth.connect.connectors.';

// --- Steps and rules -----------------------------------------------------------------------

const SCOPES: Readonly<Record<string, NonNullable<StepInput['scope']>>> = {
  CONNECTOR: 'connector',
  CHANNEL: 'channel',
  GLOBAL_CHANNEL: 'global_channel',
  GLOBAL: 'global',
  RESPONSE: 'response',
};

/** Fields the engine pastes into the step's script as expressions; an absent one is no code. */
function expressions(node: XmlNode, names: readonly string[]): string[] | undefined {
  const out: string[] = [];
  for (const name of names) {
    const one = child(node, name);
    if (one === undefined) continue;
    const text = textOf(one);
    if (text === undefined) return undefined;
    if (text.trim() !== '') out.push(text);
  }
  return out;
}
/** The texts of a list field (`values`), or of the pairs of `replacements`. */
function listed(node: XmlNode | undefined): string[] | undefined {
  const out: string[] = [];
  for (const one of node?.children ?? []) {
    const texts = one.children.length > 0 ? one.children.map(textOf) : [textOf(one)];
    for (const text of texts) {
      if (text === undefined) return undefined;
      if (text.trim() !== '') out.push(text);
    }
  }
  return out;
}
const joined = (...lists: (string[] | undefined)[]): string[] | undefined =>
  lists.every((list) => list !== undefined) ? lists.flat() : undefined;

type Shape = Omit<StepInput, 'number' | 'on'>;
const withExpressions = (type: 'expressions' | 'mapper', list: string[] | undefined): Shape =>
  list === undefined ? { type: 'unknown' } : { type, expressions: list };

function script(node: XmlNode): Shape {
  const text = field(node, 'script');
  return text === undefined ? { type: 'unknown' } : { type: 'script', text };
}
function mapper(node: XmlNode): Shape {
  const replaced = listed(child(node, 'replacements'));
  const values = expressions(node, ['mapping', 'defaultValue']);
  const variable = field(node, 'variable');
  const scope = SCOPES[field(node, 'scope') ?? 'CHANNEL'];
  // With replacements the map does not hold what `mapping` says: its value is not followed.
  if (isBlank(variable) || scope === undefined || replaced === undefined || replaced.length > 0) {
    return withExpressions('expressions', joined(values, replaced));
  }
  const shape = withExpressions('mapper', values);
  return shape.type === 'mapper' ? { ...shape, variable: variable as string, scope } : shape;
}
const condition = (node: XmlNode): Shape =>
  withExpressions(
    'expressions',
    joined(expressions(node, ['field']), listed(child(node, 'values'))),
  );
function iterator(node: XmlNode): Shape {
  const properties = child(node, 'properties');
  const inside = child(properties, 'children');
  const own = joined(
    properties === undefined ? undefined : expressions(properties, ['target']),
    listed(child(properties, 'prefixSubstitutions')),
  );
  if (own === undefined || inside === undefined) return { type: 'unknown' };
  return { type: 'iterator', expressions: own, steps: stepsOf(inside) };
}

const STEPS: Readonly<Record<string, (node: XmlNode) => Shape>> = {
  [`${PLUGINS}javascriptstep.JavaScriptStep`]: script,
  [`${PLUGINS}javascriptrule.JavaScriptRule`]: script,
  [`${PLUGINS}mapper.MapperStep`]: mapper,
  [`${PLUGINS}messagebuilder.MessageBuilderStep`]: (node) =>
    withExpressions(
      'expressions',
      joined(
        expressions(node, ['messageSegment', 'mapping', 'defaultValue']),
        listed(child(node, 'replacements')),
      ),
    ),
  [`${PLUGINS}rulebuilder.RuleBuilderRule`]: condition,
  // Its field and its values are expressions the engine runs, so it is no step without code.
  [`${PLUGINS}destinationsetfilter.DestinationSetFilterStep`]: condition,
  // The engine pastes the style sheet into the script as an expression too. It is also given as
  // text: what it opens (`document()`, an import) stands in the XML and not in the code.
  [`${PLUGINS}xsltstep.XsltStep`]: (node) => {
    const own = expressions(node, ['sourceXml', 'template']);
    const stylesheet = field(node, 'template');
    return own === undefined || stylesheet === undefined
      ? { type: 'unknown' }
      : { type: 'xslt', expressions: own, stylesheet };
  },
  [`${PLUGINS}scriptfilestep.ExternalScriptStep`]: () => ({ type: 'external_script' }),
  [`${PLUGINS}scriptfilerule.ExternalScriptRule`]: () => ({ type: 'external_script' }),
  'com.mirth.connect.model.IteratorStep': iterator,
  'com.mirth.connect.model.IteratorRule': iterator,
};

/** The steps of one list, numbered by their place in it: the engine runs them in this order. */
function stepsOf(list: XmlNode): StepInput[] {
  return list.children.map((node, number) => {
    const known = Object.hasOwn(STEPS, node.name) ? STEPS[node.name] : undefined;
    const shape: Shape =
      known === undefined || 'reference' in node.attributes ? { type: 'unknown' } : known(node);
    return { number, on: isOn(node), ...shape };
  });
}

/** Fields of a filter or a transformer that hold no step. */
const LIST_FIELDS = new Set([
  ...['elements', 'inboundTemplate', 'outboundTemplate', 'inboundDataType', 'outboundDataType'],
  ...['inboundProperties', 'outboundProperties'],
]);

// --- Connectors ----------------------------------------------------------------------------

/** Connectors that run no script of their own. A web service listener can name a class. */
const WITHOUT_SCRIPT = new Set(
  [
    ...['dimse.DICOMReceiverProperties', 'dimse.DICOMDispatcherProperties'],
    ...['doc.DocumentDispatcherProperties', 'smtp.SmtpDispatcherProperties'],
    ...['file.FileReceiverProperties', 'file.FileDispatcherProperties'],
    ...['http.HttpReceiverProperties', 'http.HttpDispatcherProperties'],
    ...['jms.JmsReceiverProperties', 'jms.JmsDispatcherProperties'],
    ...['tcp.TcpReceiverProperties', 'tcp.TcpDispatcherProperties'],
    ...['vm.VmReceiverProperties', 'vm.VmDispatcherProperties'],
    ...['ws.WebServiceReceiverProperties', 'ws.WebServiceDispatcherProperties'],
  ].map((name) => CONNECTORS + name),
);
const WEB_SERVICE_LISTENER = `${CONNECTORS}ws.WebServiceReceiverProperties`;
const WEB_SERVICE_DEFAULT = `${CONNECTORS}ws.DefaultAcceptMessage`;
const SCRIPT_READER = `${CONNECTORS}js.JavaScriptReceiverProperties`;
const SCRIPT_WRITER = `${CONNECTORS}js.JavaScriptDispatcherProperties`;
const DATABASE_READER = `${CONNECTORS}jdbc.DatabaseReceiverProperties`;
const DATABASE_WRITER = `${CONNECTORS}jdbc.DatabaseDispatcherProperties`;
const AUTH_SCRIPT = `${PLUGINS}httpauth.javascript.JavaScriptHttpAuthProperties`;
const AUTH_CLASS = `${PLUGINS}httpauth.custom.CustomHttpAuthProperties`;
/** `updateMode` of a Database Reader that runs nothing after a message. */
const UPDATE_NEVER = '1';

const ATTACHMENT_SCRIPT = 'JavaScript';
/** Attachment handlers of the engine that run no script. */
const ATTACHMENT_WITHOUT_SCRIPT = new Set(['None', 'Entire Message', 'Regex', 'DICOM']);

const CHANNEL_SCRIPTS: readonly [field: string, kind: ChannelScriptKind][] = [
  ['deployScript', 'deploy'],
  ['undeployScript', 'undeploy'],
  ['preprocessingScript', 'preprocessor'],
  ['postprocessingScript', 'postprocessor'],
];

/** One channel version, ready for the reader. */
export interface ChannelCode {
  channelId: string;
  revision: number;
  input: CodeUsesInput;
  /** Channel scripts the engine does not run as the channel is set. */
  off: readonly ScriptKind[];
  /** Places the reader cannot be given. */
  notRead: readonly ScriptRead[];
}

/** What several channels share, in the memory of the gateway. */
export interface SharedCode {
  templates: readonly TemplateInput[];
  globalScripts: CodeUsesInput['globalScripts'];
  /** One value of the configuration map; left out when the map could not be read. */
  configuration?: CodeUsesInput['configuration'];
}

class ChannelReader {
  readonly notRead: ScriptRead[] = [];
  readonly scripts: { kind: ChannelScriptKind; text: string }[] = [];
  readonly off: ScriptKind[] = [];
  /** Fields that were taken, or whose place was said to be not read. */
  private readonly taken = new Set<XmlNode>();

  constructor(private readonly channel: XmlNode) {}

  read(): { connectors: ConnectorInput[] } {
    for (const [name, kind] of CHANNEL_SCRIPTS) {
      const node = child(this.channel, name);
      if (node !== undefined) this.channelScript(node, kind, true);
    }
    this.attachment(at(this.channel, 'properties', 'attachmentProperties'));
    const connectors: ConnectorInput[] = [];
    const source = child(this.channel, 'sourceConnector');
    if (source === undefined) this.miss({ kind: 'connector_script', connector: 0 }, true);
    else {
      connectors.push(this.connector(source, 0));
      this.batch(source);
    }
    for (const node of child(this.channel, 'destinationConnectors')?.children ?? []) {
      const number = wholeNumber(field(node, 'metaDataId'));
      if (number === undefined || 'reference' in node.attributes) {
        // Its scripts have no place of their own.
        this.miss({ kind: 'connector_script' }, isOn(node));
        this.taken.add(node);
      } else connectors.push(this.connector(node, number));
    }
    this.leftOver(this.channel, undefined, true);
    return { connectors };
  }

  private miss(place: ScriptPlace, on: boolean, reason: NotReadReason = 'unknown_class'): void {
    this.notRead.push({ place, on, state: 'not_read', reason });
  }

  private channelScript(node: XmlNode, kind: ChannelScriptKind, on: boolean): void {
    this.taken.add(node);
    const text = textOf(node);
    if (text === undefined) this.miss({ kind }, on, 'not_readable');
    else if (text.trim() !== '') {
      this.scripts.push({ kind, text });
      if (!on) this.off.push(kind);
    }
  }

  private attachment(node: XmlNode | undefined): void {
    if (node === undefined) return;
    const type = field(node, 'type') ?? 'None';
    if (ATTACHMENT_WITHOUT_SCRIPT.has(type)) return;
    if (type !== ATTACHMENT_SCRIPT) return this.miss({ kind: 'attachment' }, true);
    const entry = child(node, 'properties')?.children.find(
      (one) => textOf(one.children[0]) === 'javascript.script',
    );
    if (entry?.children[1] !== undefined) this.channelScript(entry.children[1], 'attachment', true);
  }

  /** The script that cuts a batch: only the source's incoming data type can run one. */
  private batch(source: XmlNode): void {
    const settings = at(source, 'transformer', 'inboundProperties', 'batchProperties');
    const node = child(settings, 'batchScript');
    if (node === undefined) return;
    const runs =
      field(settings, 'splitType') === 'JavaScript' &&
      field(at(source, 'properties', 'sourceConnectorProperties'), 'processBatch') === 'true';
    this.channelScript(node, 'batch', runs);
  }

  private connector(node: XmlNode, number: number): ConnectorInput {
    const on = isOn(node);
    const list = (name: string, kind: ScriptKind): StepInput[] => {
      const part = child(node, name);
      if (part === undefined) return [];
      const elements = child(part, 'elements');
      // Steps under another name: an engine this file does not know.
      if (part.children.some((one) => !LIST_FIELDS.has(one.name)) || 'reference' in part.attributes)
        this.miss({ kind, connector: number }, on, 'unknown_step');
      if (elements === undefined) return [];
      this.taken.add(elements);
      return stepsOf(elements);
    };
    const connector = {
      number,
      on,
      rules: list('filter', 'filter'),
      steps: list('transformer', 'transformer'),
      responseSteps: list('responseTransformer', 'response_transformer'),
    };
    const properties = child(node, 'properties');
    return { ...connector, ...this.own(properties, number, on) };
  }

  /** The scripts and the SQL of the connector itself. */
  private own(
    properties: XmlNode | undefined,
    connector: number,
    on: boolean,
  ): Pick<ConnectorInput, 'scripts' | 'database'> {
    const place = { kind: 'connector_script', connector } as const;
    const name = properties?.attributes.class;
    const take = (
      parent: XmlNode | undefined,
      from: string,
      kind: 'connector_script' | 'after_script',
      runs = true,
    ): ConnectorInput['scripts'] => {
      const node = child(parent, from);
      if (node === undefined) return [];
      this.taken.add(node);
      const text = textOf(node);
      if (text === undefined) this.miss({ kind, connector }, on && runs, 'not_readable');
      return text === undefined || text.trim() === '' ? [] : [{ kind, text, on: runs }];
    };
    if (name === SCRIPT_READER || name === SCRIPT_WRITER) {
      return { scripts: take(properties, 'script', 'connector_script') };
    }
    if (name === DATABASE_READER || name === DATABASE_WRITER) {
      const statement = name === DATABASE_READER ? 'select' : 'query';
      const afterOn = field(properties, 'updateMode') !== UPDATE_NEVER;
      const hasAfter = name === DATABASE_READER;
      const useScript = field(properties, 'useScript');
      if (useScript === 'true') {
        return {
          scripts: [
            ...take(properties, statement, 'connector_script'),
            ...(hasAfter ? take(properties, 'update', 'after_script', afterOn) : []),
          ],
        };
      }
      const text = field(properties, statement);
      if (useScript !== 'false' || text === undefined) {
        this.miss(place, on, 'not_readable');
        return { scripts: [] };
      }
      const driver = field(properties, 'driver');
      const after = hasAfter ? field(properties, 'update') : undefined;
      return {
        scripts: [],
        database: {
          url: field(properties, 'url') ?? '',
          statement: text,
          ...(driver === undefined ? {} : { driver }),
          ...(after === undefined ? {} : { afterStatement: after, afterStatementOn: afterOn }),
        },
      };
    }
    if (name === undefined || !WITHOUT_SCRIPT.has(name)) {
      this.miss(place, on);
      return { scripts: [] };
    }
    if (name === WEB_SERVICE_LISTENER) {
      const service = field(properties, 'className');
      if (!isBlank(service) && service !== WEB_SERVICE_DEFAULT) this.miss(place, on);
    }
    // The check of a caller of an HTTP or web service listener.
    const plugins = child(properties, 'pluginProperties');
    if (child(plugins, AUTH_CLASS) !== undefined) this.miss(place, on);
    return { scripts: take(child(plugins, AUTH_SCRIPT), 'script', 'connector_script') };
  }

  /** Any other field whose name says script and that holds something: said, not passed over. */
  private leftOver(node: XmlNode, connector: number | undefined, on: boolean): void {
    if (this.taken.has(node)) return;
    if (SCRIPT_FIELD.test(node.name) && node.name !== 'useScript') {
      if (node.children.length === 0 && node.text.trim() === '') return;
      // A batch script anywhere but at the source is kept by the engine and never run.
      const runs = on && node.name !== 'batchScript';
      this.miss(
        { kind: 'connector_script', ...(connector === undefined ? {} : { connector }) },
        runs,
      );
      return;
    }
    if (node.name === 'exportData') return;
    const isConnector = node.name === 'sourceConnector' || node.name === 'connector';
    const number = isConnector
      ? (wholeNumber(field(node, 'metaDataId')) ?? (node.name === 'connector' ? undefined : 0))
      : connector;
    for (const one of node.children) this.leftOver(one, number, isConnector ? isOn(node) : on);
  }
}

/** The name of a field (a class has dots) with the word script; not `description`. */
const SCRIPT_FIELD = /^[^.]*script(?!ion)[^.]*$/i;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The code of one channel definition. Undefined: it is not a channel's definition. */
export function channelCodeOf(channel: XmlNode, shared: SharedCode): ChannelCode | undefined {
  const channelId = field(channel, 'id');
  const revision = wholeNumber(field(channel, 'revision'));
  if (channel.name !== 'channel' || channelId === undefined || !UUID.test(channelId)) {
    return undefined;
  }
  if (revision === undefined) return undefined;
  const reader = new ChannelReader(channel);
  const { connectors } = reader.read();
  return {
    channelId: channelId.toLowerCase(),
    revision,
    input: {
      scripts: reader.scripts,
      connectors,
      templates: shared.templates,
      globalScripts: shared.globalScripts,
      ...(shared.configuration === undefined ? {} : { configuration: shared.configuration }),
    },
    off: reader.off,
    notRead: reader.notRead,
  };
}

/** A script place as one text: no two scripts of a channel's answer have the same. */
export const placeKey = (place: ScriptPlace): string =>
  `${place.kind}:${place.connector ?? ''}:${place.step?.join('.') ?? ''}`;

const WEIGHT = { not_read: 2, uses: 1, no_use: 0 } as const;

/** Reads the code of one channel version in one go. */
export function readChannelCode(code: ChannelCode): CodeUses {
  const work = channelCodeInPieces(code);
  for (;;) {
    const step = work.next();
    if (step.done === true) return step.value;
  }
}

/**
 * Reads the code of one channel version: each script place once, and what could not be given.
 * At each `yield` the caller can give the event loop back.
 */
export function* channelCodeInPieces(code: ChannelCode): Generator<void, CodeUses> {
  const { uses, scripts, dropped } = yield* codeUsesInPieces(code.input);
  const isOff = (place: ScriptPlace): boolean => code.off.includes(place.kind);
  const places = new Map<string, ScriptRead>();
  for (const found of [...scripts, ...code.notRead]) {
    const script = isOff(found.place) ? { ...found, on: false } : found;
    const key = placeKey(script.place);
    const known = places.get(key);
    if (known === undefined) places.set(key, script);
    else {
      // The worst answer stands, among those of the scripts that run.
      const worse = known.on === script.on ? WEIGHT[script.state] > WEIGHT[known.state] : script.on;
      if (worse) places.set(key, script);
    }
  }
  return {
    scripts: [...places.values()],
    uses: uses.map((use) => (isOff(use.place) ? { ...use, on: false } : use)),
    dropped,
  };
}

// --- What channels share -------------------------------------------------------------------

export interface TemplateLibrary {
  includeNewChannels: boolean;
  enabledChannelIds: ReadonlySet<string>;
  disabledChannelIds: ReadonlySet<string>;
  templateIds: readonly string[];
}
export interface TemplateSet {
  libraries: readonly TemplateLibrary[];
  templates: ReadonlyMap<string, TemplateInput>;
}

const TEMPLATE_TYPES: Readonly<Record<string, TemplateInput['type']>> = {
  FUNCTION: 'function',
  DRAG_AND_DROP_CODE: 'drag_and_drop',
  COMPILED_CODE: 'compiled',
};
/** A template whose text has a form this file does not know: the reader cannot read it either. */
const UNREADABLE = '/*';
const MISSING: TemplateInput = { name: '', type: 'function', text: UNREADABLE, contexts: [] };

const idsOf = (node: XmlNode | undefined): Set<string> =>
  new Set((node?.children ?? []).map((one) => one.text.toLowerCase()));

/** The answers of the engine's library list and template list. Undefined: not such lists. */
export function templateSet(
  libraries: XmlNode | undefined,
  templates: XmlNode | undefined,
): TemplateSet | undefined {
  if (libraries === undefined || templates === undefined) return undefined;
  const isListOf = (list: XmlNode, name: string): boolean =>
    list.children.every((one) => one.name === name && field(one, 'id') !== undefined);
  if (!isListOf(libraries, 'codeTemplateLibrary') || !isListOf(templates, 'codeTemplate')) {
    return undefined;
  }
  return {
    libraries: libraries.children.map((library) => ({
      includeNewChannels: field(library, 'includeNewChannels') === 'true',
      enabledChannelIds: idsOf(child(library, 'enabledChannelIds')),
      disabledChannelIds: idsOf(child(library, 'disabledChannelIds')),
      templateIds: (child(library, 'codeTemplates')?.children ?? []).flatMap(
        (one) => field(one, 'id')?.toLowerCase() ?? [],
      ),
    })),
    templates: new Map(
      templates.children.map((template) => {
        const properties = child(template, 'properties');
        const type = field(properties, 'type') ?? field(template, 'type') ?? '';
        const contexts = at(template, 'contextSet', 'delegate')?.children ?? [];
        return [
          (field(template, 'id') as string).toLowerCase(),
          {
            name: field(template, 'name') ?? '',
            // A type the engine does not have yet is read like a function.
            type: TEMPLATE_TYPES[type] ?? 'function',
            text: field(properties, 'code') ?? field(template, 'code') ?? UNREADABLE,
            contexts: contexts.map((one) => one.text),
          },
        ];
      }),
    ),
  };
}

/**
 * The templates of the libraries linked to a channel, by the engine's own rule: the channel is
 * switched on for the library, or the library takes new channels and it is not switched off.
 */
export function linkedTemplates(set: TemplateSet, channelId: string): TemplateInput[] {
  const id = channelId.toLowerCase();
  const found = new Map<string, TemplateInput>();
  for (const library of set.libraries) {
    const isLinked =
      library.enabledChannelIds.has(id) ||
      (library.includeNewChannels && !library.disabledChannelIds.has(id));
    if (!isLinked) continue;
    for (const templateId of library.templateIds) {
      const template = set.templates.get(templateId);
      // In the library and not in the list: its functions are there for the engine alone, so the
      // scripts that can call them are not read to their end.
      found.set(templateId, template ?? MISSING);
    }
  }
  return [...found.values()];
}

/** The entries of one of the engine's maps: key and value node. Undefined: not a map. */
function entriesOf(map: XmlNode | undefined): [string, XmlNode][] | undefined {
  if (map === undefined || !/map$/i.test(map.name)) return undefined;
  const out: [string, XmlNode][] = [];
  for (const entry of map.children) {
    const key = textOf(entry.children[0]);
    const value = entry.children[1];
    if (entry.name !== 'entry' || key === undefined || value === undefined) return undefined;
    out.push([key, value]);
  }
  return out;
}

const GLOBAL_SCRIPTS: Readonly<Record<string, GlobalScriptKind>> = {
  Deploy: 'global_deploy',
  Undeploy: 'global_undeploy',
  Preprocessor: 'global_preprocessor',
  Postprocessor: 'global_postprocessor',
};

/** The engine's global scripts. Undefined: not such an answer. */
export function globalScripts(
  map: XmlNode | undefined,
): CodeUsesInput['globalScripts'] | undefined {
  const entries = entriesOf(map);
  if (entries === undefined) return undefined;
  const out: { kind: GlobalScriptKind; text: string }[] = [];
  for (const [key, value] of entries) {
    const kind = Object.hasOwn(GLOBAL_SCRIPTS, key) ? GLOBAL_SCRIPTS[key] : undefined;
    const text = textOf(value);
    if (kind === undefined) continue;
    if (text === undefined) return undefined;
    out.push({ kind, text });
  }
  return out;
}

/** The values of the configuration map, for the memory of one pass. Undefined: not such an answer. */
export function configurationValues(map: XmlNode | undefined): Map<string, string> | undefined {
  const entries = entriesOf(map);
  if (entries === undefined) return undefined;
  const out = new Map<string, string>();
  for (const [key, value] of entries) {
    // An older engine writes the value alone, a newer one an object with a comment beside it.
    const text = value.children.length > 0 ? field(value, 'value') : textOf(value);
    if (text !== undefined && !out.has(key)) out.set(key, text);
  }
  return out;
}
