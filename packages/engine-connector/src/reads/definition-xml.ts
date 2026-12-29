/**
 * M20: a channel definition as the engine's XML, turned into the engine's own JSON text.
 *
 * Mirth answers `GET /channels/{id}` natively as XML (XmlMessageBodyWriter writes it straight
 * as UTF-8). Its JSON form is that same XML put through JsonXmlUtil.xmlToJson, which on a JVM
 * whose default charset is windows-1252 fails for some characters. So the gateway asks for the
 * XML and does the conversion itself, by the engine's own rules, read from the source at tag
 * 4.5.2 (JsonXmlUtil.java:73-108, MirthArrayTarget.java, and Staxon 1.3: JsonXMLStreamWriter,
 * AutoPrimitiveTarget, JsonStreamTargetImpl):
 *
 * - the document is an object with one key, the root element's name;
 * - an element with no attribute, no child and no text is `null`; with text only it is that
 *   text; otherwise it is an object: attributes first as `@name` (always text), then its
 *   children, then its text as `$`;
 * - children with the same name are grouped under the first one's place, and are an array
 *   when there are two or more (MirthArrayTarget: a linked map per object);
 * - text is `true`, `false` or `null` when it is exactly that word, a number when it matches
 *   AutoPrimitiveTarget's pattern (written as java.math.BigDecimal.toString writes it), and a
 *   string otherwise; text is never trimmed, and whitespace-only text is dropped only when
 *   an element follows or came before it (Character.isWhitespace);
 * - text beside a child element is an error (the engine: "Mixed content is not supported");
 * - strings are escaped as JsonStreamTargetImpl.encode escapes them and nothing else is.
 *
 * The answer is JSON text, byte for byte what the engine's JSON form holds for a definition it
 * can answer, so a stored backup's hash does not move.
 *
 * Refused, all as the one fixed code `bad_xml`: any DOCTYPE (so no entity declaration and no
 * external reference can exist), any entity but the five predefined ones and character
 * references, a processing instruction, a name with a colon (a namespace: the engine's own
 * serializer writes none), a nesting deeper than `MAX_DEPTH`, bytes that are not UTF-8, and
 * anything that is not well-formed XML 1.0. Nothing here logs, and no error carries any part
 * of the text or of the parser's message.
 */
import { SaxesParser } from 'saxes';

export type DefinitionXmlErrorCode = 'bad_xml' | 'too_large';

/** A definition that could not be converted. A fixed code only, never any of its text. */
export class DefinitionXmlError extends Error {
  constructor(readonly code: DefinitionXmlErrorCode) {
    super(`definition xml: ${code}`);
    this.name = 'DefinitionXmlError';
  }
}

/**
 * The deepest element nesting accepted. The engine's own JSON writer keeps its positions in
 * arrays of 64 (JsonStreamTargetImpl.java:28-29), so it cannot answer a deeper one either.
 */
export const DEFINITION_XML_MAX_DEPTH = 60;

const bad = (): never => {
  throw new DefinitionXmlError('bad_xml');
};

/** java.lang.Character.isWhitespace, for every character of the text. */
const JAVA_WHITESPACE =
  // eslint-disable-next-line no-control-regex
  /^[\u0009-\u000D\u001C-\u001F\u0020\u1680\u2000-\u2006\u2008-\u200A\u2028\u2029\u205F\u3000]*$/;

/** AutoPrimitiveTarget.java:28. */
const NUMBER = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/;

/**
 * `new BigDecimal(text).toString()` for a text that matched NUMBER, or undefined when Java
 * would refuse the exponent (the engine's JSON form fails there; the text stays a string).
 */
function bigDecimalText(match: RegExpExecArray): string | undefined {
  const [, sign = '', whole = '0', fraction = '', exponentText = '0'] = match;
  if (exponentText.replace(/^[+-]/, '').replace(/^0+/, '').length > 9) return undefined;
  const exponent = Number(exponentText);
  const scale = fraction.length - exponent;
  if (!Number.isSafeInteger(scale) || Math.abs(scale) > 2_147_483_647) return undefined;
  const digits = (whole + fraction).replace(/^0+(?=[0-9])/, '');
  const zero = /^0+$/.test(digits);
  // BigDecimal keeps no sign for zero.
  const minus = sign === '-' && !zero ? '-' : '';
  const adjusted = digits.length - 1 - scale;
  if (scale >= 0 && adjusted >= -6) {
    if (scale === 0) return minus + digits;
    const point = digits.length - scale;
    return point > 0
      ? `${minus}${digits.slice(0, point)}.${digits.slice(point)}`
      : `${minus}0.${'0'.repeat(-point)}${digits}`;
  }
  const mantissa = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
  return `${minus}${mantissa}${adjusted === 0 ? '' : `E${adjusted > 0 ? '+' : ''}${adjusted}`}`;
}

const ESCAPES: Readonly<Record<string, string>> = {
  '"': '\\"',
  '\\': '\\\\',
  '\b': '\\b',
  '\f': '\\f',
  '\n': '\\n',
  '\r': '\\r',
  '\t': '\\t',
};

/** JsonStreamTargetImpl.encode (lines 64-99), in quotes. */
function quoted(value: string): string {
  return `"${value.replace(
    // eslint-disable-next-line no-control-regex
    /["\\\u0000-\u001F]/g,
    (c) => ESCAPES[c] ?? `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`,
  )}"`;
}

/** An element's text as AutoPrimitiveTarget.value writes it (lines 45-61). */
function primitive(text: string): string {
  if (text === 'true' || text === 'false' || text === 'null') return text;
  const match = NUMBER.exec(text);
  if (match !== null) {
    const number = bigDecimalText(match);
    if (number !== undefined) return number;
  }
  return quoted(text);
}

interface Frame<T> {
  name: string;
  attributes: [string, string][];
  /** Each child with its name, in the order of the document. */
  children: [string, T][];
  /** The text so far, when no child element has started. */
  text: string | undefined;
}

function jsonOf(frame: Frame<string>): string {
  if (frame.attributes.length === 0 && frame.children.length === 0) {
    return frame.text === undefined ? 'null' : primitive(frame.text);
  }
  // Each child name, in the order first seen, with every value written under it.
  const children = new Map<string, string[]>();
  for (const [name, value] of frame.children) {
    const values = children.get(name);
    if (values === undefined) children.set(name, [value]);
    else values.push(value);
  }
  const fields = frame.attributes.map(([name, value]) => `"@${name}":${quoted(value)}`);
  for (const [name, values] of children) {
    fields.push(`"${name}":${values.length > 1 ? `[${values.join(',')}]` : (values[0] ?? 'null')}`);
  }
  if (frame.text !== undefined) fields.push(`"$":${primitive(frame.text)}`);
  return `{${fields.join(',')}}`;
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
// Not Buffer: the web app runs this too (definition-text.ts).
const encoder = new TextEncoder();
const byteLength = (text: string): number => encoder.encode(text).byteLength;

/**
 * One element of a definition, with its children in the order of the document. The JSON form
 * groups the children of a list by their class, so the order of a filter's rules or a
 * transformer's steps is lost there; the engine runs them in this order (M35 O2).
 */
export interface XmlNode {
  name: string;
  attributes: Readonly<Record<string, string>>;
  children: readonly XmlNode[];
  /** The text of an element without a child, as it is written: '' when there is none. */
  text: string;
}

/**
 * Converts one definition. `xml` is the engine's answer: text, or its bytes (which must be
 * UTF-8). `maxBytes` bounds the bytes of the XML and, again, of the JSON text returned.
 * Throws DefinitionXmlError.
 */
export function definitionXmlToJson(xml: string | Uint8Array, maxBytes: number): string {
  const root = atOnce(parsing(xml, maxBytes, jsonOf));
  const json = `{"${root.name}":${root.value}}`;
  if (byteLength(json) > maxBytes) throw new DefinitionXmlError('too_large');
  return json;
}

/** The same definition as a tree in the order of the document. Throws DefinitionXmlError. */
export function definitionXmlToTree(xml: string | Uint8Array, maxBytes: number): XmlNode {
  return atOnce(definitionTreeInPieces(xml, maxBytes));
}

/**
 * The same in pieces: at each `yield` the caller can give the event loop back. A definition of
 * the full size takes a third of a second.
 */
export function* definitionTreeInPieces(
  xml: string | Uint8Array,
  maxBytes: number,
): Generator<void, XmlNode> {
  const root = yield* parsing<XmlNode>(xml, maxBytes, (frame) => ({
    name: frame.name,
    attributes: Object.fromEntries(frame.attributes),
    children: frame.children.map(([, child]) => child),
    text: frame.children.length === 0 ? (frame.text ?? '') : '',
  }));
  return root.value;
}

function atOnce<T>(work: Generator<void, T>): T {
  for (;;) {
    const step = work.next();
    if (step.done === true) return step.value;
  }
}

function* parsing<T>(
  xml: string | Uint8Array,
  maxBytes: number,
  close: (frame: Frame<T>) => T,
): Generator<void, { name: string; value: T }> {
  let text: string;
  if (typeof xml === 'string') {
    if (byteLength(xml) > maxBytes) throw new DefinitionXmlError('too_large');
    text = xml;
  } else {
    if (xml.byteLength > maxBytes) throw new DefinitionXmlError('too_large');
    try {
      text = utf8.decode(xml);
    } catch {
      return bad();
    }
  }
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  // Before the parser sees anything: a definition holds no markup declaration. The engine's
  // serializer writes every `<` of a value as `&lt;`, so this never refuses a real one.
  if (/<!(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)/i.test(text)) bad();

  const stack: Frame<T>[] = [];
  let root: { name: string; value: T } | undefined;
  const parser = new SaxesParser({ xmlns: false, position: false });
  parser.on('error', bad);
  parser.on('doctype', bad);
  parser.on('processinginstruction', bad);
  parser.on('xmldecl', (declaration) => {
    const encoding = declaration.encoding;
    if (encoding !== undefined && !/^utf-?8$/i.test(encoding)) bad();
  });
  parser.on('opentagstart', (tag) => {
    if (tag.name.includes(':') || stack.length >= DEFINITION_XML_MAX_DEPTH) bad();
    const parent = stack[stack.length - 1];
    if (parent !== undefined) {
      // JsonXMLStreamWriter.writeStartElementTag (lines 153-159).
      if (parent.text !== undefined && !JAVA_WHITESPACE.test(parent.text)) bad();
      parent.text = undefined;
    }
    stack.push({ name: tag.name, attributes: [], children: [], text: undefined });
  });
  parser.on('attribute', (attribute) => {
    if (attribute.name.includes(':') || attribute.name === 'xmlns') bad();
    stack[stack.length - 1]?.attributes.push([attribute.name, attribute.value]);
  });
  const data = (value: string): void => {
    const frame = stack[stack.length - 1];
    // Outside the root element only whitespace can come, and the parser has checked it.
    if (frame === undefined) return;
    // JsonXmlUtil.NormalizeJsonStreamWriter.writeData (lines 468-498).
    if (frame.children.length === 0) frame.text = (frame.text ?? '') + value;
    else if (!JAVA_WHITESPACE.test(value)) bad();
  };
  parser.on('text', data);
  parser.on('cdata', data);
  parser.on('closetag', () => {
    const frame = stack.pop();
    if (frame === undefined) return bad();
    const value = close(frame);
    const parent = stack[stack.length - 1];
    if (parent === undefined) {
      root = { name: frame.name, value };
      return;
    }
    parent.children.push([frame.name, value]);
  });

  try {
    // In pieces, so the parser never works on one text of the whole definition's size.
    for (let at = 0; at < text.length;) {
      let end = Math.min(text.length, at + 65_536);
      // Never between the two halves of one character.
      const last = text.charCodeAt(end - 1);
      if (end < text.length && last >= 0xd800 && last <= 0xdbff) end += 1;
      parser.write(text.slice(at, end));
      at = end;
      yield;
    }
    parser.close();
  } catch {
    // Whatever the parser or a handler threw: nothing of it leaves this function.
    return bad();
  }
  if (root === undefined || stack.length !== 0) return bad();
  return root;
}
