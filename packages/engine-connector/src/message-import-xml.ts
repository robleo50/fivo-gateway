// M20 U7c: the check of one imported message where its bytes are made (the gateway). The
// content is untrusted XML that Fivo relays and never reads: this only proves it is one
// well-formed `<message>` element that the engine can take unchanged. It uses the parser the
// definitions use (saxes, a streaming reader that resolves no external entity and loads no
// DTD); nothing is kept of what it reads, and no error carries any part of the text.
import { SaxesParser } from 'saxes';

export type ImportXmlProblem =
  'import_doctype' | 'import_wrong_root' | 'import_not_carried' | 'import_not_xml';

/** Deeper than any engine's export of a message; bounds the parser's work. */
const MAX_DEPTH = 64;

/**
 * Why the message is refused, or null. The caller has made the text's own checks first
 * (@fivo/protocol messageImportProblem: no DOCTYPE or markup declaration, one `<message>`
 * block, nothing the engine would change, the size). Here the parse: `import_not_xml` for
 * anything that is not well-formed XML 1.0, an entity other than the five predefined ones, a
 * name with a colon, or a nesting deeper than MAX_DEPTH.
 */
export function importXmlProblem(xml: string): ImportXmlProblem | null {
  if (/<!(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)/i.test(xml)) return 'import_doctype';
  if (Buffer.from(xml, 'utf8').toString('utf8') !== xml) return 'import_not_carried';
  let found: ImportXmlProblem | null = null;
  const fail = (code: ImportXmlProblem): void => {
    found ??= code;
  };
  let depth = 0;
  let roots = 0;
  const parser = new SaxesParser({ xmlns: false, position: false });
  parser.on('error', () => fail('import_not_xml'));
  parser.on('doctype', () => fail('import_doctype'));
  parser.on('processinginstruction', () => fail('import_not_carried'));
  parser.on('xmldecl', () => fail('import_not_carried'));
  parser.on('opentag', (tag) => {
    if (depth === 0) {
      roots += 1;
      if (tag.name !== 'message') fail('import_wrong_root');
    }
    if (tag.name.includes(':')) fail('import_not_xml');
    if (!tag.isSelfClosing) depth += 1;
    if (depth > MAX_DEPTH) fail('import_not_xml');
  });
  parser.on('closetag', (tag) => {
    if (!tag.isSelfClosing) depth -= 1;
  });
  try {
    parser.write(xml).close();
  } catch {
    fail('import_not_xml');
  }
  if (found === null && roots !== 1) return 'import_wrong_root';
  return found;
}
