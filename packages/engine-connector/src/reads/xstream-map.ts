/**
 * M22 O1: the map viewer's answer as XML (`GET /extensions/globalmapviewer/maps/global` and
 * `.../maps/{channelId}`). Both Mirth 4.5.2 and OIE 4.7.0 answer these as XML only: asked as
 * text/plain they fail. The engine's OpenAPI document gives the answer as `Map<String,String>`,
 * which XStream writes as
 *
 *   <map><entry><string>key</string><string>value</string></entry>...</map>
 *
 * This reader is strict: it takes a root whose name ends in `map`, holding only `<entry>`
 * elements of exactly two child elements each (key, value). Anything else, an empty body
 * included, is `bad_answer`: an answer that cannot be read is never an empty map.
 *
 * What it returns is the key, the kind of value and its length. A value itself never leaves
 * this file: it is read only to tell its kind and length.
 */
import { ReadError } from './errors';

export type MapValueType = 'empty' | 'number' | 'boolean' | 'json' | 'xml' | 'text';

export interface MapPair {
  key: string;
  valueType: MapValueType;
  length: number;
}

interface XmlElement {
  name: string;
  children: XmlElement[];
  /** The decoded text directly inside the element (not inside its children). */
  text: string;
  /** Where the element starts and ends in the source, for the length of a nested value. */
  start: number;
  end: number;
}

const MAX_DEPTH = 64;
const NAME = /^[A-Za-z_][\w.-]*/;
const NUMBER_ELEMENTS = new Set([
  'int',
  'long',
  'short',
  'byte',
  'double',
  'float',
  'big-decimal',
  'big-int',
]);

const bad = (): never => {
  throw new ReadError('bad_answer');
};

function decode(text: string): string {
  return text.replace(/&(#x[0-9A-Fa-f]{1,6}|#[0-9]{1,7}|lt|gt|amp|quot|apos);/g, (_all, ref) => {
    if (ref === 'lt') return '<';
    if (ref === 'gt') return '>';
    if (ref === 'amp') return '&';
    if (ref === 'quot') return '"';
    if (ref === 'apos') return "'";
    const code = ref.startsWith('#x') ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
    if (!Number.isFinite(code) || code > 0x10ffff) return bad();
    return String.fromCodePoint(code);
  });
}

/** A small, strict XML reader: elements, attributes (skipped), text and entities only. */
function parseXml(source: string): XmlElement {
  let at = 0;
  const declaration = /^\s*<\?xml[^?]*\?>/.exec(source);
  if (declaration) at = declaration[0].length;

  const skipSpace = () => {
    while (at < source.length && /\s/.test(source[at] as string)) at += 1;
  };

  const element = (depth: number): XmlElement => {
    if (depth > MAX_DEPTH) bad();
    const start = at;
    if (source[at] !== '<') bad();
    at += 1;
    const name = NAME.exec(source.slice(at, at + 256))?.[0];
    if (name === undefined) return bad();
    at += name.length;
    // Attributes (XStream writes `class`, `reference`, `resolves-to`): checked, not kept.
    const tagEnd = /^(?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*\s*(\/?)>/.exec(
      source.slice(at),
    );
    if (tagEnd === null) return bad();
    at += tagEnd[0].length;
    const node: XmlElement = { name, children: [], text: '', start, end: at };
    if (tagEnd[1] === '/') return node;
    let raw = '';
    for (;;) {
      if (at >= source.length) bad();
      if (source.startsWith('</', at)) {
        const close = new RegExp(`^</${name.replace(/\./g, '\\.')}\\s*>`).exec(source.slice(at));
        if (close === null) bad();
        at += (close as RegExpExecArray)[0].length;
        node.text = decode(raw);
        node.end = at;
        return node;
      }
      if (source.startsWith('<!', at) || source.startsWith('<?', at)) bad();
      if (source[at] === '<') {
        node.children.push(element(depth + 1));
        continue;
      }
      const next = source.indexOf('<', at);
      const until = next === -1 ? source.length : next;
      raw += source.slice(at, until);
      at = until;
    }
  };

  skipSpace();
  const root = element(0);
  skipSpace();
  if (at !== source.length) bad();
  return root;
}

/** The kind of a text value, as the map read reports it. */
export function textValueType(value: string): MapValueType {
  const text = value.trim();
  if (text === '') return 'empty';
  if (/^-?\d+(?:\.\d+)?$/.test(text)) return 'number';
  if (text === 'true' || text === 'false') return 'boolean';
  if (/^[[{]/.test(text)) return 'json';
  if (text.startsWith('<')) return 'xml';
  return 'text';
}

function valueOf(value: XmlElement): { valueType: MapValueType; length: number } {
  if (value.children.length > 0) {
    // A nested object, list or map: its kind is xml, its length that of its XML.
    if (value.text.trim() !== '') bad();
    return { valueType: 'xml', length: value.end - value.start };
  }
  if (value.name === 'null') return { valueType: 'empty', length: 0 };
  if (NUMBER_ELEMENTS.has(value.name)) {
    return {
      valueType: textValueType(value.text) === 'number' ? 'number' : 'text',
      length: value.text.length,
    };
  }
  if (value.name === 'boolean') {
    return {
      valueType: textValueType(value.text) === 'boolean' ? 'boolean' : 'text',
      length: value.text.length,
    };
  }
  return { valueType: textValueType(value.text), length: value.text.length };
}

/**
 * The keys of an XStream map with the kind and length of each value. Throws ReadError
 * `bad_answer` for anything that is not such a map.
 */
export function parseXStreamMap(body: string): MapPair[] {
  if (body.trim() === '') bad();
  const root = parseXml(body);
  if (!/map$/i.test(root.name) || root.text.trim() !== '') bad();
  return root.children.map((entry) => {
    if (entry.name !== 'entry' || entry.children.length !== 2 || entry.text.trim() !== '') {
      return bad();
    }
    const [key, value] = entry.children as [XmlElement, XmlElement];
    if (key.children.length > 0) bad();
    const keyText = key.name === 'null' ? 'null' : key.text;
    return { key: keyText, ...valueOf(value) };
  });
}
