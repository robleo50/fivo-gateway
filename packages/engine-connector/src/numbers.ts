/**
 * M20: whether every number of a definition is written back exactly as it stands. Moved out of
 * channel-save.ts (M20 U5c) so the web app can ask the same of a file before it is imported;
 * nothing here imports anything.
 */

/**
 * True when every number of a JSON text reads back from JavaScript exactly as it is written
 * there: `JSON.parse` then `JSON.stringify` changes none. `text` must be valid JSON. Scans
 * outside strings only; a digit string in quotes is a string and is always kept.
 */
export function numbersKept(text: string): boolean {
  const number = /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
  for (let at = 0; at < text.length;) {
    const char = text[at] as string;
    if (char === '"') {
      // To the closing quote; an escaped character is skipped with its backslash.
      for (at++; at < text.length && text[at] !== '"'; at++) if (text[at] === '\\') at++;
      at++;
    } else if (char === '-' || (char >= '0' && char <= '9')) {
      number.lastIndex = at;
      const token = number.exec(text)?.[0];
      if (token === undefined || String(Number(token)) !== token) return false;
      at += token.length;
    } else {
      at++;
    }
  }
  return true;
}

/** The text the read turns into a JSON number (definition-xml.ts NUMBER, AutoPrimitiveTarget). */
const NUMBER_LIKE = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;

const decodeXml = (text: string): string =>
  text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/g, (_all, name: string) => {
    if (name.startsWith('#x')) return String.fromCodePoint(parseInt(name.slice(2), 16));
    if (name.startsWith('#')) return String.fromCodePoint(parseInt(name.slice(1), 10));
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[name] as string;
  });

/**
 * M20: true when every element text, CDATA section and attribute value of the engine's XML
 * that the read turns into a number is written there exactly as JavaScript writes that number
 * back. The read already rewrites some forms (`-0` reads as `0`, `5E0` as `5`, as the engine's
 * own JSON does), so `numbersKept` on the read's JSON cannot see them; here they are seen in
 * the engine's own text. Refusing more than needed is safe: the save is only refused.
 */
export function xmlNumbersKept(xml: string): boolean {
  const kept = (raw: string): boolean => {
    const text = decodeXml(raw);
    return !NUMBER_LIKE.test(text) || String(Number(text)) === text;
  };
  for (const match of xml.matchAll(/<!\[CDATA\[([\s\S]*?)\]\]>/g)) {
    if (!kept(match[1] ?? '')) return false;
  }
  const outside = xml.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '<![CDATA[]]>');
  for (const match of outside.matchAll(/>([^<]*)</g)) if (!kept(match[1] ?? '')) return false;
  // Attributes only inside a start tag: a script's `x = "1.0"` is element text, kept as text.
  for (const tag of outside.matchAll(/<[A-Za-z_][^<>]*>/g)) {
    for (const match of tag[0].matchAll(/\s[^\s=<>]+\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
      if (!kept(match[1] ?? match[2] ?? '')) return false;
    }
  }
  return true;
}
