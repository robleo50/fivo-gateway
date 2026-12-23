/**
 * M20 U8c: one engine alert, read, backed up, changed, switched, created and rolled back
 * (openspec change m20-engine-alerts-and-settings-writes, design.md sections 1, 5, 6 and 7).
 *
 * The engine replaces an alert whole on a write (A7) and writes the alert of the body's id,
 * whatever the path says (A4, A5). So a change here is a merge into the engine's own XML: the
 * text the engine gave is kept, and only the elements of the named fields whose value changed
 * are cut out and put in again. Every other byte goes back as it came: the `properties`, an
 * element a later version adds, the white space. Nothing is parsed and serialized again.
 *
 * Read and written as XML in UTF-8 (A10: the JSON form loses characters on a windows-1252
 * JVM). The switch is the engine's own `_enable` and `_disable` (A9), which change the flag
 * and nothing else; an update never changes the flag.
 *
 * Nothing here logs, and no error carries any part of a value or of the engine's answer: a
 * fixed code, and for `stored_differs` the names of the fields.
 */
import { createHash } from 'node:crypto';
import type { ReadTransport } from './reads/run';
import { ReadError } from './reads/errors';

export const ALERTS_PATH = '/api/alerts';
export const ENGINE_ALERT_BODY_KIND = 'engine-alert-xml';
/** The allow-list ids of the four calls that write an alert. There is no delete. */
export const UPDATE_ENGINE_ALERT_CALL = 'update-engine-alert';
export const CREATE_ENGINE_ALERT_CALL = 'create-engine-alert';
export const ENABLE_ENGINE_ALERT_CALL = 'enable-engine-alert';
export const DISABLE_ENGINE_ALERT_CALL = 'disable-engine-alert';

const ACTION_KINDS = ['Email', 'Channel', 'User'] as const;
const ERROR_TYPES = [
  'ANY',
  'SOURCE_CONNECTOR',
  'DESTINATION_CONNECTOR',
  'SERIALIZER',
  'FILTER',
  'TRANSFORMER',
  'USER_DEFINED_TRANSFORMER',
  'RESPONSE_TRANSFORMER',
  'RESPONSE_VALIDATION',
  'ATTACHMENT_HANDLER',
  'DEPLOY_SCRIPT',
  'PREPROCESSOR_SCRIPT',
  'POSTPROCESSOR_SCRIPT',
  'UNDEPLOY_SCRIPT',
] as const;
const FIELDS = [
  'name',
  'channels',
  'error_types',
  'pattern',
  'actions',
  'subject',
  'body',
] as const;
type Field = (typeof FIELDS)[number];

export interface EngineAlertChannelsValue {
  new_channel_source: boolean;
  new_channel_destination: boolean;
  enabled: string[];
  disabled: string[];
  partial: {
    channel_id: string;
    enabled_connectors: (number | null)[];
    disabled_connectors: (number | null)[];
  }[];
}
/** The named fields of an alert. An empty pattern, subject or body is "none". */
export interface EngineAlertValue {
  name: string;
  channels: EngineAlertChannelsValue;
  error_types: string[];
  pattern: string;
  actions: { kind: string; recipient: string }[];
  subject: string;
  body: string;
}
export type EngineAlertReadOnly = 'other_trigger' | 'action_groups' | 'other_shape';

export type EngineAlertErrorCode =
  | 'bad_definition'
  | 'bad_answer'
  | 'answer_too_large'
  | 'not_found'
  | 'engine_error'
  | 'forbidden_character'
  /** Another alert of the engine has the name. Nothing was sent. */
  | 'name_taken'
  /** A create whose id the engine already has. Nothing was sent. */
  | 'alert_exists'
  /** An alert of another shape: nothing of it is changed, and it is never switched on. */
  | 'alert_not_editable'
  | 'stored_differs'
  | 'save_unverified';

/** A fixed code, and for `stored_differs` the names of the fields. Never a value. */
export class EngineAlertError extends Error {
  constructor(
    readonly code: EngineAlertErrorCode,
    readonly fields: readonly string[] = [],
  ) {
    super(`engine alert: ${code}`);
    this.name = 'EngineAlertError';
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

// ---------------------------------------------------------------------------------------
// The engine's XML, read with the place of every element in the text.
// ---------------------------------------------------------------------------------------

interface Node {
  name: string;
  attrs: Record<string, string>;
  children: Node[];
  /** The text of an element with no element inside it, entities read. */
  text: string;
  /** From the `<` of the open tag to after the `>` of the close tag. */
  start: number;
  end: number;
  /** Where `</name>` begins: a new child goes in here. -1 for `<name/>`. */
  innerEnd: number;
}

const TAG = /<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>/y;
const ATTR = /([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/g;
const ENTITY = /&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|(amp|lt|gt|quot|apos));/g;
const NAMED: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

function decoded(raw: string, bad: () => never): string {
  // What an XML reader does to a line end, before the entities are read.
  const text = raw.replace(/\r\n?/g, '\n');
  if (/&/.test(text.replace(ENTITY, ''))) bad();
  return text.replace(ENTITY, (_all, hex?: string, dec?: string, named?: string) => {
    if (named !== undefined) return NAMED[named] as string;
    const code = hex !== undefined ? parseInt(hex, 16) : Number(dec);
    if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return bad();
    return String.fromCodePoint(code);
  });
}

/**
 * Reads one XML document into elements with their places. No DOCTYPE, no entity declaration
 * and no processing instruction is accepted. Throws `bad_answer` for anything else it does not
 * read exactly.
 */
function scan(xml: string): Node {
  const bad = (): never => {
    throw new EngineAlertError('bad_answer');
  };
  if (/<!(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)|<\?/i.test(xml)) bad();
  const stack: Node[] = [];
  let root: Node | undefined;
  let at = 0;
  while (at < xml.length) {
    const top = stack[stack.length - 1];
    if (xml.startsWith('<!--', at)) {
      const end = xml.indexOf('-->', at + 4);
      if (end < 0) bad();
      at = end + 3;
    } else if (xml.startsWith('<![CDATA[', at)) {
      const end = xml.indexOf(']]>', at + 9);
      if (end < 0 || top === undefined) return bad();
      top.text += xml.slice(at + 9, end);
      at = end + 3;
    } else if (xml.startsWith('</', at)) {
      const end = xml.indexOf('>', at);
      const node = stack.pop();
      if (end < 0 || node === undefined || xml.slice(at + 2, end).trimEnd() !== node.name) {
        return bad();
      }
      node.innerEnd = at;
      node.end = end + 1;
      at = end + 1;
    } else if (xml[at] === '<') {
      TAG.lastIndex = at;
      const match = TAG.exec(xml);
      if (match === null) return bad();
      const attrs: Record<string, string> = {};
      for (const attr of (match[2] as string).matchAll(ATTR)) {
        attrs[attr[1] as string] = decoded(attr[2] ?? attr[3] ?? '', bad);
      }
      const node: Node = {
        name: match[1] as string,
        attrs,
        children: [],
        text: '',
        start: at,
        end: TAG.lastIndex,
        innerEnd: -1,
      };
      if (top !== undefined) top.children.push(node);
      else if (root === undefined) root = node;
      else return bad();
      if (match[3] !== '/') stack.push(node);
      at = TAG.lastIndex;
    } else {
      const next = xml.indexOf('<', at);
      const end = next < 0 ? xml.length : next;
      const raw = xml.slice(at, end);
      if (top !== undefined) top.text += decoded(raw, bad);
      else if (raw.trim() !== '') bad();
      at = end;
    }
  }
  if (stack.length > 0 || root === undefined) return bad();
  return root;
}

// ---------------------------------------------------------------------------------------
// One alert as it is held: its text, the named fields, and where each of them is.
// ---------------------------------------------------------------------------------------

/** One place a named value lives: its element when there is one, else its parent. */
interface Slot {
  node: Node | undefined;
  parent: Node;
}
type SlotName =
  | 'name'
  | 'newChannelSource'
  | 'newChannelDestination'
  | 'enabledChannels'
  | 'disabledChannels'
  | 'partialChannels'
  | 'errorEventTypes'
  | 'regex'
  | 'actions'
  | 'subject'
  | 'template';

interface Held {
  /** The engine's text, exactly (a leading byte order mark apart). */
  xml: string;
  id: string;
  name: string;
  enabled: boolean;
  enabledNode: Node;
  reason: EngineAlertReadOnly | null;
  /** Null: an alert of another shape. */
  content: EngineAlertValue | null;
  slots: Record<SlotName, Slot> | null;
  propertiesKept: number;
}

class Shape extends Error {
  constructor(readonly reason: EngineAlertReadOnly) {
    super(reason);
  }
}
const other = (): never => {
  throw new Shape('other_shape');
};

/** The one child of that name, or undefined. Two of them: another shape. */
function child(parent: Node, name: string): Node | undefined {
  const found = parent.children.filter((node) => node.name === name);
  if (found.length > 1) return other();
  return found[0];
}
/** The text of an element that holds text only. A reference to another element: another shape. */
function leaf(node: Node | undefined): string | undefined {
  if (node === undefined) return undefined;
  if (node.children.length > 0 || node.attrs.reference !== undefined) return other();
  return node.text;
}
const flag = (node: Node | undefined): boolean => {
  const text = leaf(node);
  if (text === undefined) return false;
  if (text !== 'true' && text !== 'false') return other();
  return text === 'true';
};
const idList = (node: Node | undefined): string[] => {
  if (node === undefined) return [];
  if (node.attrs.reference !== undefined) return other();
  return node.children.map((entry) => {
    const text = entry.name === 'string' ? (leaf(entry) ?? '').toLowerCase() : '';
    return UUID.test(text) ? text : other();
  });
};
const connectorList = (node: Node | undefined): (number | null)[] => {
  if (node === undefined) return [];
  if (node.attrs.reference !== undefined) return other();
  return node.children.map((entry) => {
    if (entry.name === 'null' && entry.children.length === 0 && entry.text === '') return null;
    const text = entry.name === 'int' ? (leaf(entry) ?? '') : '';
    return /^[0-9]{1,7}$/.test(text) ? Number(text) : other();
  });
};

function hold(text: string): Held {
  const bad = (): never => {
    throw new EngineAlertError('bad_answer');
  };
  const xml = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const root = scan(xml);
  if (root.name !== 'alertModel' || root.innerEnd < 0) bad();
  let id: string;
  let name: string;
  let enabledNode: Node;
  try {
    id = (leaf(child(root, 'id')) ?? '').toLowerCase();
    name = leaf(child(root, 'name')) ?? '';
    const found = child(root, 'enabled');
    if (found === undefined) return bad();
    enabledNode = found;
  } catch {
    return bad();
  }
  const enabledText = enabledNode.children.length === 0 ? enabledNode.text : '';
  if (!UUID.test(id) || (enabledText !== 'true' && enabledText !== 'false')) bad();
  const properties = root.children.filter((node) => node.name === 'properties');
  const propertiesKept = properties.reduce((sum, node) => sum + node.children.length, 0);
  const base = { xml, id, name, enabled: enabledText === 'true', enabledNode, propertiesKept };
  try {
    const trigger = child(root, 'trigger');
    if (trigger === undefined || trigger.attrs.class !== 'defaultTrigger') {
      throw new Shape('other_trigger');
    }
    const groups = child(root, 'actionGroups');
    if (groups === undefined || groups.children.length !== 1) throw new Shape('action_groups');
    const group = groups.children[0] as Node;
    if (group.name !== 'alertActionGroup') throw new Shape('action_groups');
    const channels = child(trigger, 'alertChannels');
    if (channels === undefined || channels.innerEnd < 0 || trigger.innerEnd < 0) return other();
    if (group.innerEnd < 0 || channels.attrs.reference !== undefined) return other();
    const slot = (parent: Node, element: string): Slot => ({
      node: child(parent, element),
      parent,
    });
    const slots: Record<SlotName, Slot> = {
      name: slot(root, 'name'),
      newChannelSource: slot(channels, 'newChannelSource'),
      newChannelDestination: slot(channels, 'newChannelDestination'),
      enabledChannels: slot(channels, 'enabledChannels'),
      disabledChannels: slot(channels, 'disabledChannels'),
      partialChannels: slot(channels, 'partialChannels'),
      errorEventTypes: slot(trigger, 'errorEventTypes'),
      regex: slot(trigger, 'regex'),
      actions: slot(group, 'actions'),
      subject: slot(group, 'subject'),
      template: slot(group, 'template'),
    };
    const partial = (slots.partialChannels.node?.children ?? []).map((entry) => {
      const [key, value] = entry.children;
      if (entry.name !== 'entry' || entry.children.length !== 2 || !key || !value) return other();
      const channelId = key.name === 'string' ? (leaf(key) ?? '').toLowerCase() : '';
      if (!UUID.test(channelId) || value.name !== 'alertConnectors') return other();
      if (
        value.children.some((n) => !['enabledConnectors', 'disabledConnectors'].includes(n.name))
      ) {
        return other();
      }
      return {
        channel_id: channelId,
        enabled_connectors: connectorList(child(value, 'enabledConnectors')),
        disabled_connectors: connectorList(child(value, 'disabledConnectors')),
      };
    });
    if (slots.partialChannels.node?.attrs.reference !== undefined) return other();
    const types = slots.errorEventTypes.node;
    if (types?.attrs.reference !== undefined) return other();
    const errorTypes = (types?.children ?? []).map((entry) => {
      const type = entry.name === 'errorEventType' ? (leaf(entry) ?? '') : '';
      return (ERROR_TYPES as readonly string[]).includes(type) ? type : other();
    });
    if (slots.actions.node?.attrs.reference !== undefined) return other();
    const actions = (slots.actions.node?.children ?? []).map((entry) => {
      if (entry.name !== 'alertAction' || entry.attrs.reference !== undefined) return other();
      if (entry.children.some((n) => n.name !== 'protocol' && n.name !== 'recipient')) {
        return other();
      }
      const kind = leaf(child(entry, 'protocol')) ?? '';
      const recipient = leaf(child(entry, 'recipient'));
      if (!(ACTION_KINDS as readonly string[]).includes(kind) || recipient === undefined) {
        return other();
      }
      return { kind, recipient };
    });
    const content: EngineAlertValue = {
      name,
      channels: {
        new_channel_source: flag(slots.newChannelSource.node),
        new_channel_destination: flag(slots.newChannelDestination.node),
        enabled: idList(slots.enabledChannels.node),
        disabled: idList(slots.disabledChannels.node),
        partial,
      },
      error_types: errorTypes,
      pattern: leaf(slots.regex.node) ?? '',
      actions,
      subject: leaf(slots.subject.node) ?? '',
      body: leaf(slots.template.node) ?? '',
    };
    return { ...base, reason: null, content: canonical(content), slots };
  } catch (error) {
    if (!(error instanceof Shape)) throw error;
    return { ...base, reason: error.reason, content: null, slots: null };
  }
}

const ordered = <T>(values: readonly T[], key: (value: T) => string): T[] => {
  const seen = new Set<string>();
  return [...values]
    .sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0))
    .filter((value) => !seen.has(key(value)) && seen.add(key(value)) !== undefined);
};
const connectorKey = (value: number | null): string =>
  value === null ? '' : String(value).padStart(9, '0');

/** The one form every digest and comparison uses (protocol: canonicalEngineAlertContent). */
function canonical(content: EngineAlertValue): EngineAlertValue {
  const ids = (list: readonly string[]): string[] => ordered(list, (id) => id);
  return {
    name: content.name,
    channels: {
      new_channel_source: content.channels.new_channel_source,
      new_channel_destination: content.channels.new_channel_destination,
      enabled: ids(content.channels.enabled),
      disabled: ids(content.channels.disabled),
      partial: ordered(content.channels.partial, (p) => p.channel_id).map((p) => ({
        channel_id: p.channel_id,
        enabled_connectors: ordered(p.enabled_connectors, connectorKey),
        disabled_connectors: ordered(p.disabled_connectors, connectorKey),
      })),
    },
    error_types: ERROR_TYPES.filter((type) => content.error_types.includes(type)),
    pattern: content.pattern,
    actions: content.actions.map((a) => ({ kind: a.kind, recipient: a.recipient })),
    subject: content.subject,
    body: content.body,
  };
}

const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
const changedFields = (before: EngineAlertValue, after: EngineAlertValue): Field[] =>
  FIELDS.filter((field) => !same(before[field], after[field]));

/** The full digest: over the alert's whole text as the engine gave it. For the backup. */
export const engineAlertSha256 = (xml: string): string => sha256(`fivo:engine-alert:v1\n${xml}`);

/** What `read.engine_alert` answers, but for the digest. */
export interface EngineAlertView {
  id: string;
  name: string;
  enabled: boolean;
  editable: boolean;
  reason: EngineAlertReadOnly | null;
  content: EngineAlertValue | null;
  properties_kept: number;
}
const viewOf = (held: Held): EngineAlertView => ({
  id: held.id,
  name: held.name,
  enabled: held.enabled,
  editable: held.content !== null,
  reason: held.reason,
  content: held.content,
  properties_kept: held.propertiesKept,
});
/** The view digest: over exactly what the read shows. Never over a property. */
export const engineAlertViewSha256 = (view: EngineAlertView): string =>
  sha256(
    `fivo:engine-alert-view:v1\n${JSON.stringify([
      view.id,
      view.name,
      view.enabled,
      view.editable,
      view.reason,
      view.content === null ? null : canonical(view.content),
      view.properties_kept,
    ])}`,
  );

/** The view of one alert's XML: for the hub (a backup's text) and for tests. */
export function engineAlertOfXml(xml: string): EngineAlertView & { digest: string } {
  const view = viewOf(hold(xml));
  return { ...view, digest: engineAlertViewSha256(view) };
}

/** A backup's text: the alert's id and its whole XML, exactly as the engine gave it. */
export const engineAlertBackupText = (id: string, xml: string): string =>
  JSON.stringify({ engineAlert: { id, xml } });

/** The id and the XML of a backup's text. Throws `bad_definition` for anything else. */
export function parseEngineAlertBackup(text: string): { id: string; xml: string } {
  const bad = (): never => {
    throw new EngineAlertError('bad_definition');
  };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return bad();
  }
  const inner = (parsed as { engineAlert?: unknown } | null)?.engineAlert as
    { id?: unknown; xml?: unknown } | undefined;
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    Object.keys(parsed).join() !== 'engineAlert' ||
    typeof inner !== 'object' ||
    inner === null ||
    Object.keys(inner).join() !== 'id,xml' ||
    typeof inner.id !== 'string' ||
    typeof inner.xml !== 'string'
  ) {
    return bad();
  }
  try {
    if (hold(inner.xml).id !== inner.id) return bad();
  } catch {
    return bad();
  }
  return { id: inner.id, xml: inner.xml };
}

// ---------------------------------------------------------------------------------------
// Building: the elements of the named fields, and the merge.
// ---------------------------------------------------------------------------------------

// XML 1.0 allows #x9, #xA, #xD, #x20-#xD7FF, #xE000-#xFFFD and the planes above.
// eslint-disable-next-line no-control-regex
const FORBIDDEN = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/;
const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

const escaped = (value: string): string =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    // A bare carriage return is turned into a line feed by every XML reader.
    .replace(/\r/g, '&#13;');
const element = (name: string, inner: string): string =>
  inner === '' ? `<${name}/>` : `<${name}>${inner}</${name}>`;
const text = (name: string, value: string): string => `<${name}>${escaped(value)}</${name}>`;
const strings = (ids: readonly string[]): string => ids.map((id) => text('string', id)).join('');
const ints = (ids: readonly (number | null)[]): string =>
  ids.map((id) => (id === null ? '<null/>' : `<int>${id}</int>`)).join('');

/** The element of each slot for a content. */
function slotXml(content: EngineAlertValue): Record<SlotName, string> {
  const c = content.channels;
  return {
    name: text('name', content.name),
    newChannelSource: text('newChannelSource', String(c.new_channel_source)),
    newChannelDestination: text('newChannelDestination', String(c.new_channel_destination)),
    enabledChannels: element('enabledChannels', strings(c.enabled)),
    disabledChannels: element('disabledChannels', strings(c.disabled)),
    partialChannels: element(
      'partialChannels',
      c.partial
        .map(
          (p) =>
            `<entry>${text('string', p.channel_id)}<alertConnectors>${element(
              'enabledConnectors',
              ints(p.enabled_connectors),
            )}${element('disabledConnectors', ints(p.disabled_connectors))}</alertConnectors></entry>`,
        )
        .join(''),
    ),
    errorEventTypes: element(
      'errorEventTypes',
      content.error_types.map((type) => text('errorEventType', type)).join(''),
    ),
    regex: text('regex', content.pattern),
    actions: element(
      'actions',
      content.actions
        .map(
          (a) =>
            `<alertAction>${text('protocol', a.kind)}${text('recipient', a.recipient)}</alertAction>`,
        )
        .join(''),
    ),
    subject: text('subject', content.subject),
    template: text('template', content.body),
  };
}

/** What each slot holds, for the comparison that decides whether it is written. */
const slotValues = (content: EngineAlertValue): Record<SlotName, unknown> => ({
  name: content.name,
  newChannelSource: content.channels.new_channel_source,
  newChannelDestination: content.channels.new_channel_destination,
  enabledChannels: content.channels.enabled,
  disabledChannels: content.channels.disabled,
  partialChannels: content.channels.partial,
  errorEventTypes: content.error_types,
  regex: content.pattern,
  actions: content.actions,
  subject: content.subject,
  template: content.body,
});

/** A content that can be written: the right types, no character XML forbids. */
function checked(value: unknown): EngineAlertValue {
  const bad = (): never => {
    throw new EngineAlertError('bad_definition');
  };
  const c = value as EngineAlertValue;
  const strs = (list: unknown): list is string[] =>
    Array.isArray(list) && list.every((id) => typeof id === 'string' && UUID.test(id));
  const nums = (list: unknown): boolean =>
    Array.isArray(list) &&
    list.every((id) => id === null || (Number.isInteger(id) && id >= 0 && id <= 1_000_000));
  if (
    typeof c !== 'object' ||
    c === null ||
    Object.keys(c).sort().join() !== [...FIELDS].sort().join() ||
    [c.name, c.pattern, c.subject, c.body].some((t) => typeof t !== 'string') ||
    c.name === '' ||
    typeof c.channels !== 'object' ||
    c.channels === null ||
    typeof c.channels.new_channel_source !== 'boolean' ||
    typeof c.channels.new_channel_destination !== 'boolean' ||
    !strs(c.channels.enabled) ||
    !strs(c.channels.disabled) ||
    !Array.isArray(c.channels.partial) ||
    !c.channels.partial.every(
      (p) => strs([p?.channel_id]) && nums(p.enabled_connectors) && nums(p.disabled_connectors),
    ) ||
    !Array.isArray(c.error_types) ||
    !c.error_types.every((type) => (ERROR_TYPES as readonly string[]).includes(type)) ||
    !Array.isArray(c.actions) ||
    !c.actions.every(
      (a) =>
        (ACTION_KINDS as readonly string[]).includes(a?.kind) &&
        typeof a.recipient === 'string' &&
        a.recipient !== '',
    )
  ) {
    return bad();
  }
  const texts = [c.name, c.pattern, c.subject, c.body, ...c.actions.map((a) => a.recipient)];
  if (texts.some((t) => FORBIDDEN.test(t) || LONE.test(t))) {
    throw new EngineAlertError('forbidden_character');
  }
  return canonical(c);
}

/**
 * The merge. The engine's own text with the elements of the named fields whose value differs
 * cut out and put in again; a field the engine has no element for goes in just before its
 * parent's close tag. Every other byte is the engine's. `enabled` is never touched.
 */
function merged(held: Held, content: EngineAlertValue): string {
  if (held.content === null || held.slots === null) {
    throw new EngineAlertError('alert_not_editable');
  }
  const before = slotValues(held.content);
  const after = slotValues(content);
  const parts = slotXml(content);
  const cuts: { start: number; end: number; put: string }[] = [];
  for (const name of Object.keys(parts) as SlotName[]) {
    if (same(before[name], after[name])) continue;
    const slot = held.slots[name];
    cuts.push(
      slot.node === undefined
        ? { start: slot.parent.innerEnd, end: slot.parent.innerEnd, put: parts[name] }
        : { start: slot.node.start, end: slot.node.end, put: parts[name] },
    );
  }
  let xml = held.xml;
  for (const cut of cuts.sort((a, b) => b.start - a.start)) {
    xml = xml.slice(0, cut.start) + cut.put + xml.slice(cut.end);
  }
  // What was built must read as what was meant, or nothing is sent.
  const built = hold(xml);
  if (built.content === null || !same(built.content, content) || built.enabled !== held.enabled) {
    throw new EngineAlertError('bad_definition');
  }
  return xml;
}

/** For tests and the hub's own checks: the merge of a content into an alert's XML. */
export const mergeEngineAlertXml = (xml: string, content: EngineAlertValue): string =>
  merged(hold(xml), checked(content));

/** A new alert from a fixed frame, with the engine's version. Always switched off. */
export function newEngineAlertXml(id: string, content: EngineAlertValue, version: string): string {
  if (!UUID.test(id) || !/^[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}$/.test(version)) {
    throw new EngineAlertError('bad_definition');
  }
  const p = slotXml(checked(content));
  return (
    `<alertModel version="${version}"><id>${id}</id>${p.name}<enabled>false</enabled>` +
    `<trigger class="defaultTrigger"><alertChannels>${p.newChannelSource}${p.newChannelDestination}` +
    `${p.enabledChannels}${p.disabledChannels}${p.partialChannels}</alertChannels>` +
    `${p.errorEventTypes}${p.regex}</trigger><actionGroups><alertActionGroup>${p.actions}` +
    `${p.subject}${p.template}</alertActionGroup></actionGroups><properties/></alertModel>`
  );
}

/**
 * What the gate accepts as an `engine-alert-xml` body: one `<alertModel>` with one id; for a
 * PUT the id of the path (the engine writes the alert of the body's id, design.md A4). No
 * DOCTYPE, no entity declaration, no processing instruction.
 */
export function engineAlertBodyFits(body: string, path: string): boolean {
  try {
    const { id } = hold(body);
    if (path.toLowerCase() === ALERTS_PATH) return true;
    return path.toLowerCase() === `${ALERTS_PATH}/${id}`;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------
// The calls.
// ---------------------------------------------------------------------------------------

export interface EngineAlertLimits {
  maxAnswerBytes: number;
}

/** One GET of one alert as XML. Undefined: the engine has no such alert (404). */
async function readHeld(
  transport: ReadTransport,
  id: string,
  limits: EngineAlertLimits,
): Promise<Held | undefined> {
  if (!UUID.test(id)) throw new EngineAlertError('bad_definition');
  const response = await transport.call({ method: 'GET', path: `${ALERTS_PATH}/${id}` });
  if (response.status === 404) return undefined;
  if (response.status !== 200) throw new EngineAlertError('engine_error');
  if (response.malformedText === true) throw new EngineAlertError('bad_answer');
  if (Buffer.byteLength(response.body, 'utf8') > limits.maxAnswerBytes) {
    throw new EngineAlertError('answer_too_large');
  }
  const held = hold(response.body);
  if (held.id !== id) throw new EngineAlertError('bad_answer');
  return held;
}
const required = (held: Held | undefined): Held => {
  if (held === undefined) throw new EngineAlertError('not_found');
  return held;
};

/** Refuses a name another alert of the engine has (the engine would answer 500, A6). */
async function requireNameFree(
  transport: ReadTransport,
  id: string,
  name: string,
  limits: EngineAlertLimits,
): Promise<void> {
  const response = await transport.call({
    method: 'GET',
    path: ALERTS_PATH,
    accept: 'application/xml',
  });
  if (response.status !== 200) throw new EngineAlertError('engine_error');
  if (response.malformedText === true) throw new EngineAlertError('bad_answer');
  if (Buffer.byteLength(response.body, 'utf8') > limits.maxAnswerBytes * 8) {
    throw new EngineAlertError('answer_too_large');
  }
  const list = scan(
    response.body.charCodeAt(0) === 0xfeff ? response.body.slice(1) : response.body,
  );
  if (list.name !== 'list') throw new EngineAlertError('bad_answer');
  for (const alert of list.children) {
    const otherId = alert.children.find((n) => n.name === 'id')?.text.toLowerCase();
    const otherName = alert.children.find((n) => n.name === 'name')?.text;
    // The engine compares names without regard to case.
    if (otherId !== id && otherName?.toLowerCase() === name.toLowerCase()) {
      throw new EngineAlertError('name_taken');
    }
  }
}

const asReadError = (error: unknown): never => {
  if (error instanceof EngineAlertError) {
    throw new ReadError(
      error.code === 'not_found' ||
        error.code === 'answer_too_large' ||
        error.code === 'engine_error'
        ? error.code
        : 'bad_answer',
    );
  }
  throw error;
};

/** `read.engine_alert`: one alert's named fields and its view digest. Throws ReadError. */
export async function runEngineAlertRead(
  transport: ReadTransport,
  id: string,
  limits: EngineAlertLimits,
): Promise<Record<string, unknown>> {
  const held = await readHeld(transport, id, limits).then(required).catch(asReadError);
  const view = viewOf(held);
  return { ...view, digest: engineAlertViewSha256(view) };
}

/** `backup.engine_alert`: the alert's whole XML. Throws ReadError. */
export async function runEngineAlertBackup(
  transport: ReadTransport,
  id: string,
  limits: EngineAlertLimits,
): Promise<string> {
  const held = await readHeld(transport, id, limits).then(required).catch(asReadError);
  return engineAlertBackupText(held.id, held.xml);
}

/** One write, never retried. Any answer that is not success ends here with its fixed code. */
async function write(
  transport: ReadTransport,
  spec: { method: 'PUT' | 'POST'; path: string; xml?: string },
): Promise<void> {
  const response = await transport
    .call({
      method: spec.method,
      path: spec.path,
      ...(spec.xml === undefined ? {} : { body: { kind: ENGINE_ALERT_BODY_KIND, text: spec.xml } }),
    })
    .catch((error: unknown): never => {
      // Refused before any network activity: nothing was sent.
      if (error instanceof Error && error.name === 'RuntimeAllowListError') {
        throw new EngineAlertError('bad_definition');
      }
      // Sent, and no answer came: the engine may have taken it. Never sent again.
      throw new EngineAlertError('save_unverified');
    });
  if (response.status >= 500) throw new EngineAlertError('save_unverified');
  if (response.status === 404) throw new EngineAlertError('not_found');
  if (response.status !== 204 && response.status !== 200) {
    throw new EngineAlertError('engine_error');
  }
}

/**
 * Everything of an alert's text but the elements this file writes: the named fields' and the
 * switch's. White space between elements is not compared (the engine writes its own).
 */
function rest(held: Held): string {
  const cut: Node[] = [held.enabledNode];
  for (const slot of Object.values(held.slots ?? {})) if (slot.node) cut.push(slot.node);
  let xml = held.xml;
  for (const node of cut.sort((a, b) => b.start - a.start)) {
    xml = xml.slice(0, node.start) + xml.slice(node.end);
  }
  return xml.replace(/>\s+</g, '><').trim();
}

/**
 * The read after a write: the alert must hold the content and the switch that were meant, and
 * everything else of it must be as `kept` had it. Any difference: `stored_differs` with names.
 */
async function readBack(
  transport: ReadTransport,
  id: string,
  meant: { content: EngineAlertValue | null; enabled: boolean; kept: Held | null },
  limits: EngineAlertLimits,
): Promise<string> {
  const after = await readHeld(transport, id, limits).catch((): never => {
    throw new EngineAlertError('save_unverified');
  });
  if (after === undefined) throw new EngineAlertError('stored_differs', ['other']);
  const differs: string[] =
    meant.content === null
      ? after.content === null
        ? []
        : ['other']
      : after.content === null
        ? ['other']
        : changedFields(meant.content, after.content);
  if (after.enabled !== meant.enabled) differs.push('enabled');
  if (meant.kept !== null && !differs.includes('other') && rest(after) !== rest(meant.kept)) {
    differs.push('other');
  }
  if (differs.length > 0) throw new EngineAlertError('stored_differs', differs);
  return engineAlertViewSha256(viewOf(after));
}

export interface EngineAlertWriteAnswer {
  /** False: a digest differed; nothing was sent. */
  updated: boolean;
  /** The view digest read after the write (what the next read shows). */
  viewSha256?: string;
}
export interface EngineAlertWriteHooks {
  /** Called with the engine's text just read, and the exact body, before the one write. */
  onBody?: (xml: string, before: string | null) => void;
}

const moved = (held: Held, expected: { sha256: string; viewSha256?: string }): boolean =>
  engineAlertSha256(held.xml) !== expected.sha256 ||
  (expected.viewSha256 !== undefined &&
    engineAlertViewSha256(viewOf(held)) !== expected.viewSha256);

/**
 * A person's change. Reads the alert, compares the full digest with the backup's and the view
 * digest with the read the person edited from (either differs: nothing is sent), refuses a
 * name another alert has, merges the named fields into the engine's own text, writes once with
 * the same id in path and body, and reads back. `enabled` is never changed.
 */
export async function runEngineAlertUpdate(
  transport: ReadTransport,
  id: string,
  content: EngineAlertValue,
  expected: { sha256: string; viewSha256: string },
  limits: EngineAlertLimits,
  hooks: EngineAlertWriteHooks = {},
): Promise<EngineAlertWriteAnswer> {
  const wanted = checked(content);
  const before = required(await readHeld(transport, id, limits));
  if (moved(before, expected)) return { updated: false };
  const xml = merged(before, wanted);
  if (xml === before.xml) return { updated: true, viewSha256: expected.viewSha256 };
  if (wanted.name !== before.name) await requireNameFree(transport, id, wanted.name, limits);
  hooks.onBody?.(xml, before.xml);
  await write(transport, { method: 'PUT', path: `${ALERTS_PATH}/${before.id}`, xml });
  const viewSha256 = await readBack(
    transport,
    id,
    { content: wanted, enabled: before.enabled, kept: before },
    limits,
  );
  return { updated: true, viewSha256 };
}

/**
 * A person's switch: the engine's own `_enable` or `_disable`, after the same two comparisons.
 * After it only `enabled` may differ. An alert of another shape can be switched off (that is
 * proven by the read back, whatever it holds) and never on: nobody could be told who it tells.
 */
export async function runEngineAlertSetEnabled(
  transport: ReadTransport,
  id: string,
  enabled: boolean,
  expected: { sha256: string; viewSha256: string },
  limits: EngineAlertLimits,
): Promise<EngineAlertWriteAnswer> {
  const before = required(await readHeld(transport, id, limits));
  if (moved(before, expected)) return { updated: false };
  if (enabled && before.content === null) throw new EngineAlertError('alert_not_editable');
  if (before.enabled === enabled) return { updated: true, viewSha256: expected.viewSha256 };
  await write(transport, {
    method: 'POST',
    path: `${ALERTS_PATH}/${before.id}/${enabled ? '_enable' : '_disable'}`,
  });
  const viewSha256 = await readBack(
    transport,
    id,
    { content: before.content, enabled, kept: before },
    limits,
  );
  return { updated: true, viewSha256 };
}

/**
 * A person's new alert. The id is the api's. The engine must answer 404 for it (a POST with an
 * id it has overwrites that alert, A5) and no alert may have the name (A6). Built from a fixed
 * frame with the engine's version, always switched off, written once and read back.
 */
export async function runEngineAlertCreate(
  transport: ReadTransport,
  id: string,
  content: EngineAlertValue,
  limits: EngineAlertLimits,
  hooks: EngineAlertWriteHooks = {},
): Promise<EngineAlertWriteAnswer> {
  const wanted = checked(content);
  if ((await readHeld(transport, id, limits)) !== undefined) {
    throw new EngineAlertError('alert_exists');
  }
  await requireNameFree(transport, id, wanted.name, limits);
  const version = await transport.call({ method: 'GET', path: '/api/server/version' });
  if (version.status !== 200) throw new EngineAlertError('engine_error');
  const xml = newEngineAlertXml(id, wanted, version.body.trim());
  hooks.onBody?.(xml, null);
  await write(transport, { method: 'POST', path: ALERTS_PATH, xml });
  const viewSha256 = await readBack(
    transport,
    id,
    { content: wanted, enabled: false, kept: null },
    limits,
  );
  return { updated: true, viewSha256 };
}

/**
 * A person's rollback: the stored backup's whole XML goes back under the same id, only when
 * the engine's full digest is `expectedSha256` (the person's own backup made just before). The
 * `enabled` flag goes back with it.
 */
export async function runEngineAlertRollback(
  transport: ReadTransport,
  id: string,
  definition: string,
  expectedSha256: string,
  limits: EngineAlertLimits,
  hooks: EngineAlertWriteHooks = {},
): Promise<EngineAlertWriteAnswer> {
  const backup = parseEngineAlertBackup(definition);
  if (backup.id !== id) throw new EngineAlertError('bad_definition');
  const stored = hold(backup.xml);
  const before = required(await readHeld(transport, id, limits));
  if (moved(before, { sha256: expectedSha256 })) return { updated: false };
  if (stored.xml === before.xml) {
    return { updated: true, viewSha256: engineAlertViewSha256(viewOf(before)) };
  }
  if (stored.name !== before.name) await requireNameFree(transport, id, stored.name, limits);
  hooks.onBody?.(stored.xml, before.xml);
  await write(transport, { method: 'PUT', path: `${ALERTS_PATH}/${id}`, xml: stored.xml });
  const viewSha256 = await readBack(
    transport,
    id,
    { content: stored.content, enabled: stored.enabled, kept: stored },
    limits,
  );
  return { updated: true, viewSha256 };
}
