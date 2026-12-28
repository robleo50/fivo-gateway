/**
 * M38 C0b: `read.connector_settings` and `read.document_template`
 * (openspec/changes/m38-connector-settings-read). Built on the gateway from the list of what
 * may be shown (connector-settings-list.ts): each value goes in the slot of its rule, under
 * the secret mask by call and by value; every other property is given by its name alone, with
 * why. A user name or a password is never read into the answer: only whether one is set. A
 * transformer's sample messages are never looked at.
 */
import { createHash } from 'node:crypto';
import { channelOf, connectorOf, connectorType } from './channel';
import type { ReadLimitsLike } from './channel';
import {
  CONNECTOR_SETTINGS,
  DATA_TYPE_SETTINGS,
  DOCUMENT_WRITER_CLASS,
  PLUGIN_SETTINGS,
} from './connector-settings-list';
import type { Rule, Slot, Spec } from './connector-settings-list';
import { SECRET_ENTRY_KEY } from './definition';
import { MASK, maskCode, maskText } from './mask';
import { bool, classWord, isObj, list, mapEntries, num, obj, str } from './mirth-json';
import type { Obj } from './mirth-json';
import { DEFAULT_LOGIN_WORD, channelSecretValues, isDefinitionSecretKey } from './secret-keys';

export type NotShownReason = 'secret' | 'unknown_property' | 'code' | 'content';
export type OtherRead = 'fivo_get_channel_code' | 'fivo_get_document_template';
export interface NotShown {
  property: string;
  reason: NotShownReason;
  read_with: OtherRead | null;
}
/** One setting: its property and one value, in the slot that names the kind of the value. */
export interface Setting {
  property: string;
  /** The name of an entry, for a map. */
  key?: string;
  empty?: true;
  flag?: boolean;
  number?: number;
  setting?: string;
  label?: string;
  text?: string;
  host?: string;
  folder?: string;
  sql?: string;
  code?: string;
  template?: string;
}
interface Part {
  settings: Setting[];
  not_shown: NotShown[];
}

/** What one answer may hold, so that it stays under the limit of a read's result. */
export const SETTINGS_LIMITS = { maxSettings: 1000, maxNotShown: 1000, maxChars: 200_000 } as const;

/** A name in a map whose value is a login, on top of the words that sound like a secret. */
const LOGIN_NAME = /user|login|principal|account|uid/i;

/** Cuts to `max` characters, never inside a mask word. */
export function cutMasked(text: string, max: number): { text: string; truncated: boolean } {
  if (text.length <= max) return { text, truncated: false };
  for (let size = 1; size < MASK.length; size++) {
    if (text.startsWith(MASK, max - size))
      return { text: text.slice(0, max - size), truncated: true };
  }
  return { text: text.slice(0, max), truncated: true };
}

const REFERENCES = /\$\{[^{}\r\n<]{1,254}\}/g;
/** A line that starts as an HL7 segment, or the separators of a header. */
const HL7_LINE = /(?:^|[\r\n>"'])\s{0,64}[A-Z][A-Z0-9]{2}[|^]|\|\^~|\^~\\/;

/**
 * Whether a writer's template is a template and not a pasted message. It is one only when
 *   1. it holds a `${...}` reference,
 *   2. it holds no line of HL7, and
 *   3. every place of a value is a reference or empty: outside the references, the tags, the
 *      names of attributes and the keys of JSON no letter and no digit is left. An attribute's
 *      value counts as a value, but for a namespace (`xmlns`) and the XML declaration.
 * Anything else, a text of words around a reference too, is not shown: when in doubt, no.
 */
export function isMessageTemplate(text: string): boolean {
  const first = text.search(REFERENCES);
  if (first < 0 || HL7_LINE.test(text)) return false;
  // Every character is looked at a bounded number of times: each step goes on from its end.
  let left = '';
  const plain = text.replace(REFERENCES, ' ');
  let i = 0;
  while (i < plain.length) {
    const c = plain.charAt(i);
    if (c !== '<') {
      left += c;
      i++;
      continue;
    }
    if (plain.startsWith('<!--', i)) return false;
    if (plain.startsWith('<![CDATA[', i)) {
      i += 9;
      continue;
    }
    if (plain.startsWith('<?xml ', i)) {
      const end = plain.indexOf('?>', i);
      if (end < 0) return false;
      i = end + 2;
      continue;
    }
    const tag = /<\/?[A-Za-z_][\w:.-]{0,127}/y;
    tag.lastIndex = i;
    const name = tag.exec(plain);
    if (name === null) return false;
    i += name[0].length;
    for (;;) {
      while (/\s/.test(plain.charAt(i))) i++;
      if (plain.charAt(i) === '/') i++;
      if (plain.charAt(i) === '>') {
        i++;
        break;
      }
      const attribute = /([A-Za-z_][\w:.-]{0,127})\s{0,8}=\s{0,8}(["'])/y;
      attribute.lastIndex = i;
      const found = attribute.exec(plain);
      if (found === null) return false;
      const from = i + found[0].length;
      const end = plain.indexOf(found[2] ?? '"', from);
      if (end < 0) return false;
      if (!/^xmlns(?::|$)/.test(found[1] ?? '')) left += ` ${plain.slice(from, end)} `;
      i = end + 1;
    }
  }
  // The keys of JSON: a quoted name before a colon.
  left = left.replace(/"[A-Za-z_][\w.-]{0,127}"\s{0,8}:/g, ' ');
  return !/[\p{L}\p{N}]/u.test(left);
}

/** Every string or number anywhere under a value, attributes left out. */
function leaves(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')
    out.push(String(value));
  else if (Array.isArray(value)) for (const item of value) leaves(item, out);
  else if (isObj(value))
    for (const [name, item] of Object.entries(value)) if (!name.startsWith('@')) leaves(item, out);
  return out;
}

const isEmpty = (value: unknown): boolean => leaves(value).every((text) => text === '');
const isScalar = (value: unknown): value is string | number | boolean =>
  typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean';

/** A number of a setting: at most nine digits, and not eight that read as a day. */
function plainNumber(value: unknown): number | null {
  const found = num(value);
  if (found === null || Math.abs(found) > 999_999_999) return null;
  return /^(?:19|20)\d{6}$/.test(String(found)) ? null : found;
}

class Builder {
  masked = 0;
  truncated = false;
  #settings = 0;
  #notShown = 0;
  #chars = 0;

  constructor(
    readonly values: readonly string[],
    readonly limits: ReadLimitsLike,
  ) {}

  add(part: Part, setting: Setting): void {
    let size = 0;
    for (const value of Object.values(setting)) if (typeof value === 'string') size += value.length;
    if (
      this.#settings >= SETTINGS_LIMITS.maxSettings ||
      this.#chars + size > SETTINGS_LIMITS.maxChars
    ) {
      this.truncated = true;
      return;
    }
    this.#settings++;
    this.#chars += size;
    part.settings.push(setting);
  }

  hide(part: Part, property: string, reason: NotShownReason, readWith: OtherRead | null = null) {
    if (this.#notShown >= SETTINGS_LIMITS.maxNotShown) {
      this.truncated = true;
      return;
    }
    this.#notShown++;
    part.not_shown.push({
      property: this.cut(this.mask(property), 255),
      reason,
      read_with: readWith,
    });
  }

  mask(value: string, code = false): string {
    const found = (code ? maskCode : maskText)(value, MASK, this.values);
    this.masked += found.masked;
    return found.text;
  }

  whole(): string {
    this.masked++;
    return MASK;
  }

  cut(value: string, max: number): string {
    const found = cutMasked(value, max);
    if (found.truncated) this.truncated = true;
    return found.text;
  }

  short(value: unknown): string {
    return this.cut(this.mask(String(value)), this.limits.maxTextChars);
  }

  long(value: unknown, code: boolean): string {
    return this.cut(this.mask(String(value), code), this.limits.maxCodeChars);
  }

  /** An address: its user part is masked by shape, and everything behind the `?` whole. */
  address(value: unknown): string {
    // The user part first: a password in it may hold a `?` of its own.
    const text = this.mask(String(value));
    const at = text.replace(REFERENCES, (found) => '_'.repeat(found.length)).indexOf('?');
    if (at < 0) return this.cut(text, this.limits.maxTextChars);
    const query = at + 1 < text.length ? this.whole() : '';
    return this.cut(`${text.slice(0, at)}?${query}`, this.limits.maxTextChars);
  }

  /** The settings of one object by its list. `prefix` is the path of the object. */
  walk(value: Obj, spec: Spec | undefined, prefix: string, part: Part, script = false): void {
    for (const [name, item] of Object.entries(value)) {
      if (name.startsWith('@') || name === '$') continue;
      const property = `${prefix}${name}`;
      const rule = spec !== undefined && Object.hasOwn(spec, name) ? spec[name] : undefined;
      // A name that is a secret by its word is one, whatever a list says.
      if (rule !== 'secret' && isDefinitionSecretKey(name)) this.hide(part, property, 'secret');
      else if (rule === undefined) this.hide(part, property, 'unknown_property');
      else if (typeof rule === 'object') this.#section(rule, item, property, part);
      else this.#one(rule, item, property, part, script);
    }
  }

  #section(rule: Exclude<Rule, Slot>, item: unknown, property: string, part: Part): void {
    if (!isObj(item)) {
      if (isEmpty(item)) this.add(part, { property, empty: true });
      else this.hide(part, property, 'unknown_property');
      return;
    }
    const known = rule.spec ?? rule.of?.[String(item['@class'])];
    this.walk(item, known, `${property}.`, part);
  }

  #one(rule: Slot, item: unknown, property: string, part: Part, script: boolean): void {
    if (rule === 'secret') return this.hide(part, property, 'secret');
    if (isEmpty(item)) return this.add(part, { property, empty: true });
    if (rule === 'content') return this.hide(part, property, 'content');
    if (rule === 'code') {
      // Only a connector's own script has a read that returns it.
      const own = property === 'script';
      return this.hide(part, property, 'code', own ? 'fivo_get_channel_code' : null);
    }
    if (rule === 'document') return this.hide(part, property, 'code', 'fivo_get_document_template');
    if (rule === 'map' || rule === 'names') {
      for (const { key, value } of mapEntries({ map: item })) {
        const secret = rule === 'names' || SECRET_ENTRY_KEY.test(key) || LOGIN_NAME.test(key);
        const found = leaves(value);
        if (found.length === 0) this.add(part, { property, key: this.short(key), empty: true });
        for (const one of found) {
          this.add(part, {
            property,
            key: this.short(key),
            ...(one === ''
              ? { empty: true as const }
              : { label: secret ? this.whole() : this.short(one) }),
          });
        }
      }
      return;
    }
    if (rule === 'list') {
      for (const one of leaves(item)) this.add(part, { property, label: this.short(one) });
      return;
    }
    if (rule === 'cron') {
      const jobs = Object.values(obj(item)).flatMap((job) => list(job));
      for (const job of jobs.map(obj)) {
        if (isScalar(job.expression))
          this.add(part, {
            property: `${property}.expression`,
            setting: this.short(job.expression),
          });
        if (isScalar(job.description) && job.description !== '')
          this.add(part, {
            property: `${property}.description`,
            text: this.short(job.description),
          });
      }
      return;
    }
    if (rule === 'scalar') {
      // A list of flags (the days without a poll) is one entry each, in its order.
      const found = isScalar(item) ? [item] : leaves(item);
      for (const one of found) {
        const flag = bool(one);
        const number = flag === null ? plainNumber(one) : null;
        this.add(part, {
          property,
          ...(flag !== null ? { flag } : number !== null ? { number } : { label: this.short(one) }),
        });
      }
      return;
    }
    if (!isScalar(item)) return this.hide(part, property, 'unknown_property');
    switch (rule) {
      case 'url':
        return this.add(part, { property, host: this.address(item) });
      case 'sql':
        return this.add(part, {
          property,
          ...(script ? { code: this.long(item, true) } : { sql: this.long(item, true) }),
        });
      case 'template':
        return isMessageTemplate(String(item))
          ? this.add(part, { property, template: this.long(item, false) })
          : this.hide(part, property, 'content');
      default:
        return this.add(part, { property, [rule]: this.short(item) });
    }
  }
}

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

/** Whether a login is set. `default` is Mirth's own word for "no login" of a File connector. */
function loginOf(props: Obj): 'set' | 'not_set' | 'default' | null {
  const held = ['username', 'password', 'passcode'].filter((name) => Object.hasOwn(props, name));
  if (held.length === 0) return null;
  const values = held.map((name) => props[name]).filter((value) => !isEmpty(value));
  if (values.length === 0) return 'not_set';
  return values.every((value) => value === DEFAULT_LOGIN_WORD) ? 'default' : 'set';
}

const DATA_TYPE_PLACES = [
  ['inbound', 'transformer', 'inbound'],
  ['outbound', 'transformer', 'outbound'],
  ['response_inbound', 'responseTransformer', 'inbound'],
  ['response_outbound', 'responseTransformer', 'outbound'],
] as const;

/** The settings of one connector, masked; undefined when the channel has no such connector. */
export function connectorSettings(
  body: unknown,
  metaDataId: number,
  limits: ReadLimitsLike,
): Record<string, unknown> | undefined {
  const channel = channelOf(body);
  const connector = connectorOf(channel, metaDataId);
  if (connector === undefined) return undefined;
  const values = channelSecretValues(channel);
  const builder = new Builder(values, limits);
  const props = obj(connector.properties);
  const className = String(props['@class']);
  const spec = Object.hasOwn(CONNECTOR_SETTINGS, className)
    ? CONNECTOR_SETTINGS[className]
    : undefined;
  const main: Part = { settings: [], not_shown: [] };
  const { pluginProperties, ...own } = props;
  builder.walk(own, spec, '', main, bool(props.useScript) === true);

  const plugins = [];
  if (isObj(pluginProperties)) {
    for (const [name, value] of Object.entries(pluginProperties).slice(0, 50)) {
      if (name.startsWith('@')) continue;
      const known = Object.hasOwn(PLUGIN_SETTINGS, name) ? PLUGIN_SETTINGS[name] : undefined;
      const part: Part = { settings: [], not_shown: [] };
      for (const one of list(value)) builder.walk(obj(one), known, '', part);
      plugins.push({ type: builder.mask(classWord(name)), known: known !== undefined, ...part });
    }
  }
  const dataTypes = [];
  for (const [place, holder, side] of DATA_TYPE_PLACES) {
    const transformer = obj(connector[holder]);
    const named = str(transformer[`${side}DataType`], 10_000);
    if (named === null) continue;
    const type = builder.cut(builder.mask(named), 64);
    const part: Part = { settings: [], not_shown: [] };
    builder.walk(obj(transformer[`${side}Properties`]), DATA_TYPE_SETTINGS, '', part);
    dataTypes.push({ place, type, ...part });
  }
  const answer = {
    channel_id: str(channel.id, 64) ?? '',
    meta_data_id: metaDataId,
    name: builder.cut(builder.mask(str(connector.name, 10_000) ?? ''), 255),
    type: connectorType({
      ...connector,
      transportName: isScalar(connector.transportName)
        ? builder.mask(String(connector.transportName))
        : undefined,
    }),
    class: builder.mask(classWord(props['@class'])),
    known: spec !== undefined,
    login: loginOf(props),
    ...main,
    plugins,
    data_types: dataTypes,
  };
  return {
    ...answer,
    masked: builder.masked,
    hidden_markers: 0,
    truncated: builder.truncated,
    // As the global scripts give theirs: of the masked view, before the agent data filter;
    // none when the view is cut.
    digest: builder.truncated ? null : sha256(JSON.stringify(answer)),
  };
}

/** The template of a Document Writer, masked; undefined when the connector is none. */
export function documentTemplate(
  body: unknown,
  metaDataId: number,
  limits: ReadLimitsLike,
): Record<string, unknown> | undefined {
  const channel = channelOf(body);
  const connector = connectorOf(channel, metaDataId);
  const props = obj(connector?.properties);
  if (connector === undefined || props['@class'] !== DOCUMENT_WRITER_CLASS) return undefined;
  const values = channelSecretValues(channel);
  const { text, masked } = maskText(
    isScalar(props.template) ? String(props.template) : '',
    MASK,
    values,
  );
  const cut = cutMasked(text, limits.maxCodeChars);
  const word = (value: unknown, max: number): string =>
    cutMasked(maskText(str(value, 10_000) ?? '', MASK, values).text, max).text;
  return {
    channel_id: str(channel.id, 64) ?? '',
    meta_data_id: metaDataId,
    name: word(connector.name, 255),
    document_type: word(props.documentType, 64),
    template: cut.text,
    masked,
    hidden_markers: 0,
    truncated: cut.truncated,
    digest: cut.truncated ? null : sha256(text),
  };
}
