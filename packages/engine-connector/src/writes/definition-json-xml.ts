/**
 * M20: a definition in the engine's JSON form (as Fivo stores and edits it), turned into the
 * engine's XML, the form every definition write travels in.
 *
 * The reverse of reads/definition-xml.ts, by the rules Mirth itself uses to turn a JSON body
 * into XML (JsonXmlUtil.jsonToXml with Staxon 1.3, read at tag 4.5.2):
 *
 * - the document is an object with one key, the root element's name;
 * - `@name` is an attribute, wherever it stands in the object (the engine moves attributes
 *   first when they are not); `$` is the element's text;
 * - any other key is a child element; an array is that element repeated, once per item, and an
 *   empty array is no element at all;
 * - `null` and an empty text are an empty element;
 * - `true`, `false` and a number are their own text. A number is written exactly as it stands
 *   in the JSON text (`1.50` stays `1.50`): the text is never turned into a JavaScript number.
 *
 * What is written is UTF-8 text with no reference for a character outside ASCII. Proved on two
 * Mirth Connect 4.5.2 containers (default charset and windows-1252): the engine reads the body
 * of an XML request as UTF-8 whatever its default charset is
 * (XmlMessageBodyReader.java:49-52), and it reads a numeric reference above U+FFFF wrongly
 * (`&#x1F44D;` is stored as U+F44D), so such a reference is never written. A carriage return
 * is written as `&#xD;`, or the engine's XML parser would drop it; in an attribute a tab and a
 * line feed are references too.
 *
 * Refused before anything can be sent, each with a fixed code: a text that is not JSON, a
 * repeated key, a root that is not one element, a name that is not a plain XML name (a colon
 * is a namespace: the read side refuses those too), text beside a child element, an array in
 * an array, a nesting deeper than the read side accepts (`bad_definition`); a character XML
 * 1.0 forbids (`forbidden_character`); a JSON text or an XML text over the limit
 * (`too_large`). Nothing here logs, and no error carries any part of the definition.
 */
import { DEFINITION_XML_MAX_DEPTH } from '../reads/definition-xml';

export type DefinitionJsonErrorCode = 'bad_definition' | 'forbidden_character' | 'too_large';

/** A definition that cannot be written as XML. A fixed code only, never any of its text. */
export class DefinitionJsonError extends Error {
  constructor(readonly code: DefinitionJsonErrorCode) {
    super(`definition json: ${code}`);
    this.name = 'DefinitionJsonError';
  }
}

const bad = (): never => {
  throw new DefinitionJsonError('bad_definition');
};

/** A value of the JSON text. A number keeps its own text. */
type Node =
  | { kind: 'object'; entries: [string, Node][] }
  | { kind: 'array'; items: Node[] }
  | { kind: 'text'; text: string }
  /** A number, `true` or `false`: written as the text it is in the JSON. */
  | { kind: 'word'; text: string }
  | { kind: 'null' };

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
};

/**
 * A strict JSON reader (RFC 8259) that keeps what `JSON.parse` loses: the text of a number, the
 * order of the keys, and the fact that a key is repeated (which is refused).
 */
class JsonReader {
  #at = 0;
  readonly #text: string;

  constructor(text: string) {
    this.#text = text;
  }

  document(): Node {
    const value = this.#value(0);
    this.#space();
    if (this.#at !== this.#text.length) bad();
    return value;
  }

  #space(): void {
    for (;;) {
      const c = this.#text.charCodeAt(this.#at);
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) return;
      this.#at += 1;
    }
  }

  #word(word: string): boolean {
    if (!this.#text.startsWith(word, this.#at)) return false;
    this.#at += word.length;
    return true;
  }

  #value(depth: number): Node {
    // Objects and arrays both count, so this bounds the recursion; the element nesting is
    // checked again when the XML is written.
    if (depth > DEFINITION_XML_MAX_DEPTH * 2) bad();
    this.#space();
    const c = this.#text[this.#at];
    if (c === '{') return this.#object(depth);
    if (c === '[') return this.#array(depth);
    if (c === '"') return { kind: 'text', text: this.#string() };
    if (this.#word('true')) return { kind: 'word', text: 'true' };
    if (this.#word('false')) return { kind: 'word', text: 'false' };
    if (this.#word('null')) return { kind: 'null' };
    NUMBER.lastIndex = this.#at;
    const number = NUMBER.exec(this.#text);
    if (number === null) return bad();
    this.#at += number[0].length;
    return { kind: 'word', text: number[0] };
  }

  #object(depth: number): Node {
    this.#at += 1;
    const entries: [string, Node][] = [];
    const seen = new Set<string>();
    this.#space();
    if (this.#text[this.#at] === '}') {
      this.#at += 1;
      return { kind: 'object', entries };
    }
    for (;;) {
      this.#space();
      if (this.#text[this.#at] !== '"') bad();
      const key = this.#string();
      // A repeated key: a reader takes the last one, the engine would get both.
      if (seen.has(key)) bad();
      seen.add(key);
      this.#space();
      if (this.#text[this.#at] !== ':') bad();
      this.#at += 1;
      entries.push([key, this.#value(depth + 1)]);
      this.#space();
      const next = this.#text[this.#at];
      this.#at += 1;
      if (next === '}') return { kind: 'object', entries };
      if (next !== ',') bad();
    }
  }

  #array(depth: number): Node {
    this.#at += 1;
    const items: Node[] = [];
    this.#space();
    if (this.#text[this.#at] === ']') {
      this.#at += 1;
      return { kind: 'array', items };
    }
    for (;;) {
      items.push(this.#value(depth + 1));
      this.#space();
      const next = this.#text[this.#at];
      this.#at += 1;
      if (next === ']') return { kind: 'array', items };
      if (next !== ',') bad();
    }
  }

  #string(): string {
    const text = this.#text;
    let at = this.#at + 1;
    let from = at;
    let out = '';
    for (;;) {
      const c = text.charCodeAt(at);
      // NaN at the end of the text: an open string.
      if (Number.isNaN(c) || c < 0x20) return bad();
      if (c === 0x22) {
        out += text.slice(from, at);
        this.#at = at + 1;
        return out;
      }
      if (c !== 0x5c) {
        at += 1;
        continue;
      }
      out += text.slice(from, at);
      const escape = text[at + 1] ?? '';
      if (escape === 'u') {
        const hex = text.slice(at + 2, at + 6);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) return bad();
        out += String.fromCharCode(Number.parseInt(hex, 16));
        at += 6;
      } else {
        const simple = SIMPLE_ESCAPES[escape];
        if (simple === undefined) return bad();
        out += simple;
        at += 2;
      }
      from = at;
    }
  }
}

/** An element or attribute name the engine's own serializer could have written. No colon. */
const NAME = /^[A-Za-z_][A-Za-z0-9._-]*$/;

/**
 * What XML 1.0 forbids in a document (its `Char` production), plus half a surrogate pair,
 * which is no character at all.
 */
const FORBIDDEN =
  // eslint-disable-next-line no-control-regex
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

const TEXT_ESCAPES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  // Always, so `]]>` can never stand in the text.
  '>': '&gt;',
  // A bare carriage return is a line end to an XML parser: it would come back as a line feed.
  '\r': '&#xD;',
};
const ATTRIBUTE_ESCAPES: Readonly<Record<string, string>> = {
  ...TEXT_ESCAPES,
  '"': '&quot;',
  // In an attribute a bare tab or line feed would come back as a space.
  '\t': '&#x9;',
  '\n': '&#xA;',
};

function checked(text: string): string {
  if (FORBIDDEN.test(text)) throw new DefinitionJsonError('forbidden_character');
  return text;
}
const escapeText = (text: string): string =>
  checked(text).replace(/[&<>\r]/g, (c) => TEXT_ESCAPES[c] ?? c);
const escapeAttribute = (text: string): string =>
  checked(text).replace(/[&<>\r"\t\n]/g, (c) => ATTRIBUTE_ESCAPES[c] ?? c);

/** The text of a value that is not an object or an array; undefined for those. */
function scalar(node: Node): string | undefined {
  if (node.kind === 'text' || node.kind === 'word') return node.text;
  return node.kind === 'null' ? '' : undefined;
}

function writeElement(name: string, node: Node, depth: number, out: string[]): void {
  if (!NAME.test(name) || depth > DEFINITION_XML_MAX_DEPTH) bad();
  if (node.kind === 'array') return bad();
  if (node.kind !== 'object') {
    const text = scalar(node) ?? '';
    out.push(text === '' ? `<${name}/>` : `<${name}>${escapeText(text)}</${name}>`);
    return;
  }
  let attributes = '';
  let text: string | undefined;
  // The start tag is written last: an attribute may stand after a child in the JSON.
  const start = out.length;
  out.push('');
  const children = out;
  for (const [key, value] of node.entries) {
    if (key.startsWith('@')) {
      const attribute = key.slice(1);
      const content = scalar(value);
      if (!NAME.test(attribute) || attribute === 'xmlns' || content === undefined) return bad();
      attributes += ` ${attribute}="${escapeAttribute(content)}"`;
    } else if (key === '$') {
      const content = scalar(value);
      if (content === undefined) return bad();
      text = content;
    } else if (value.kind === 'array') {
      for (const item of value.items) writeElement(key, item, depth + 1, children);
    } else {
      writeElement(key, value, depth + 1, children);
    }
  }
  // Text beside a child element: the engine cannot read that back (mixed content).
  const hasChildren = out.length > start + 1;
  if (text !== undefined && text !== '' && hasChildren) bad();
  if (hasChildren) {
    out[start] = `<${name}${attributes}>`;
    out.push(`</${name}>`);
  } else if (text === undefined || text === '') {
    out[start] = `<${name}${attributes}/>`;
  } else {
    out[start] = `<${name}${attributes}>${escapeText(text)}</${name}>`;
  }
}

// Not Buffer: the web app runs this too (definition-text.ts).
const encoder = new TextEncoder();
const byteLength = (text: string): number => encoder.encode(text).byteLength;

type ObjectNode = Extract<Node, { kind: 'object' }>;
const childOf = (node: Node | undefined, name: string): ObjectNode | undefined => {
  const child =
    node?.kind === 'object' ? node.entries.find(([key]) => key === name)?.[1] : undefined;
  return child?.kind === 'object' ? child : undefined;
};
/** Sets one child, in the place it had, or last. */
function setChild(node: ObjectNode, name: string, value: Node): void {
  const at = node.entries.findIndex(([key]) => key === name);
  if (at === -1) node.entries.push([name, value]);
  else node.entries[at] = [name, value];
}

/** The child object of this name; made with `entries` when there is none. */
function ensureChild(
  node: ObjectNode,
  name: string,
  entries: ObjectNode['entries'] = [],
): ObjectNode {
  const held = childOf(node, name);
  if (held !== undefined) return held;
  const made: ObjectNode = { kind: 'object', entries };
  setChild(node, name, made);
  return made;
}

export interface DefinitionJsonOptions {
  /** The root elements the definition may have. Not given: any one root. */
  roots?: readonly string[];
  /**
   * True: a text that is the root's content given bare (no wrapping key, as the read side
   * also accepts it) is written under the first of `roots`.
   */
  bare?: boolean;
  /** Written as the root element's `revision`, in place of the one the text holds. */
  revision?: number;
  /**
   * A channel: written as `exportData.metadata.lastModified` (milliseconds), in place of the
   * one the text holds. A definition without that metadata gets it, enabled: the engine stores
   * just that for one without, but then with no time, and every later write is refused
   * (channel-guard.ts).
   */
  modifiedAt?: number;
}

/**
 * Converts one definition. `maxBytes` bounds the bytes of the JSON text and, again, of the XML
 * returned. Throws DefinitionJsonError.
 */
export function definitionJsonToXml(
  json: string,
  maxBytes: number,
  options: DefinitionJsonOptions = {},
): string {
  if (byteLength(json) > maxBytes) throw new DefinitionJsonError('too_large');
  const document = new JsonReader(json).document();
  if (document.kind !== 'object') return bad();
  const { roots, revision, modifiedAt } = options;
  let name: string;
  let content: Node;
  const [first, ...more] = document.entries;
  const wrapped = first !== undefined && more.length === 0;
  if (wrapped && (roots === undefined || roots.includes(first[0]))) {
    [name, content] = first;
  } else if (
    options.bare === true &&
    roots?.[0] !== undefined &&
    // Bare: never an object that already has a wrapping key of another name.
    !(wrapped && first[1].kind === 'object')
  ) {
    name = roots[0];
    content = document;
  } else {
    return bad();
  }
  if (revision !== undefined) {
    if (content.kind !== 'object' || !Number.isSafeInteger(revision) || revision < 0) return bad();
    setChild(content, 'revision', { kind: 'word', text: String(revision) });
  }
  if (modifiedAt !== undefined) {
    if (!Number.isSafeInteger(modifiedAt) || modifiedAt < 0) return bad();
    if (content.kind !== 'object') return bad();
    const metadata = ensureChild(ensureChild(content, 'exportData'), 'metadata', [
      ['enabled', { kind: 'word', text: 'true' }],
    ]);
    setChild(metadata, 'lastModified', {
      kind: 'object',
      entries: [
        ['time', { kind: 'word', text: String(modifiedAt) }],
        ['timezone', { kind: 'text', text: 'UTC' }],
      ],
    });
  }
  const out: string[] = [];
  writeElement(name, content, 1, out);
  const xml = out.join('');
  if (byteLength(xml) > maxBytes) throw new DefinitionJsonError('too_large');
  return xml;
}
