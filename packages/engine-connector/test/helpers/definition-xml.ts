/**
 * Test only: the XML twin of a channel definition given in the engine's JSON form, so a fake
 * engine can answer `GET /api/channels/{id}` as a real one does when asked for XML (M20).
 *
 * The reverse of src/reads/definition-xml.ts: `@name` is an attribute, `$` the text, an array
 * a repeated element, `null` an empty element. Written with two-space indentation and one
 * element per line, as the engine's own serializer writes it.
 */
const escapeText = (text: string): string =>
  text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/\r/g, '&#xd;');
const escapeAttribute = (text: string): string =>
  escapeText(text).replace(/\n/g, '&#xa;').replace(/\t/g, '&#x9;');

function element(name: string, value: unknown, indent: string): string {
  if (Array.isArray(value)) {
    return value.map((item) => element(name, item, indent)).join('');
  }
  if (value === null || value === undefined) return `${indent}<${name}/>\n`;
  if (typeof value !== 'object') {
    return `${indent}<${name}>${escapeText(String(value))}</${name}>\n`;
  }
  const entries = Object.entries(value);
  const attributes = entries
    .filter(([key]) => key.startsWith('@'))
    .map(([key, text]) => ` ${key.slice(1)}="${escapeAttribute(String(text))}"`)
    .join('');
  const children = entries.filter(([key]) => !key.startsWith('@') && key !== '$');
  const text = (value as Record<string, unknown>).$;
  if (children.length === 0) {
    return text === undefined || text === null
      ? `${indent}<${name}${attributes}/>\n`
      : `${indent}<${name}${attributes}>${escapeText(String(text))}</${name}>\n`;
  }
  const inner = children.map(([key, child]) => element(key, child, `${indent}  `)).join('');
  return `${indent}<${name}${attributes}>\n${inner}${indent}</${name}>\n`;
}

/** A definition in the engine's JSON form (`{ "channel": { ... } }`) as the engine's XML. */
export function definitionXmlOf(definition: unknown): string {
  if (typeof definition !== 'object' || definition === null || Array.isArray(definition)) {
    throw new Error('a definition is an object with one root key');
  }
  const [root, ...more] = Object.entries(definition);
  if (root === undefined || more.length > 0) {
    throw new Error('a definition is an object with one root key');
  }
  return element(root[0], root[1], '').trimEnd();
}

/**
 * What a fake engine sends for the channel read: the XML twin when `body` is a JSON object,
 * and `body` itself otherwise (an empty answer, or text a test sends on purpose).
 */
export function channelAnswer(body: string): string {
  if (!body.trimStart().startsWith('{')) return body;
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return body;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return body;
  // A test that gives the channel object bare gets the root element a real engine writes.
  // M20 (XML writes): the other definition reads answer under their own root (`list`, `map`,
  // `codeTemplate`), which may be empty.
  const values = Object.values(parsed);
  const [key] = Object.keys(parsed);
  const wrapped =
    values.length === 1 &&
    ((typeof values[0] === 'object' && values[0] !== null) ||
      ['list', 'map', 'set', 'codeTemplate'].includes(key ?? ''));
  return definitionXmlOf(wrapped ? parsed : { channel: parsed });
}
