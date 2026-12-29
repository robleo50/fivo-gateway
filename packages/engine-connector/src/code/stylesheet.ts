// Whether a style sheet can read another file or run code (M35 O2). The rule runs the closed way
// round: a function in an expression is one of XPath that works on what it is given, or the
// style sheet is not read.

/** Functions, node tests and words before a bracket that reach nothing. */
const HARMLESS = new Set([
  ...['last', 'position', 'count', 'id', 'local-name', 'namespace-uri', 'name', 'string', 'concat'],
  ...['starts-with', 'contains', 'substring-before', 'substring-after', 'substring', 'not', 'lang'],
  ...['string-length', 'normalize-space', 'translate', 'boolean', 'true', 'false', 'number', 'sum'],
  ...['floor', 'ceiling', 'round', 'key', 'format-number', 'current', 'generate-id'],
  ...['system-property', 'text', 'node', 'comment', 'processing-instruction'],
  ...['and', 'or', 'div', 'mod', 'if', 'then', 'else', 'return', 'in', 'to', 'satisfies', 'union'],
  ...['eq', 'ne', 'lt', 'gt', 'le', 'ge', 'is', 'except', 'intersect', 'idiv', 'some', 'every'],
  ...['upper-case', 'lower-case', 'ends-with', 'matches', 'replace', 'tokenize', 'string-join'],
  ...['exists', 'empty', 'distinct-values', 'min', 'max', 'avg', 'abs', 'format-date', 'position'],
  ...['format-dateTime', 'format-time', 'current-date', 'current-dateTime', 'current-time'],
  ...['current-group', 'current-grouping-key', 'data', 'index-of', 'subsequence', 'reverse'],
]);
const REACHES =
  /[<:](?:import|include|import-schema|result-document|source-document|stream|merge-source|use-package|evaluate|script)\b|<!ENTITY|<!DOCTYPE|xalan|java:|\/java|saxon|extension-element-prefixes|expand-text|unparsed-text|\(:/i;
/** A character written as a number: `&#100;ocument(` is a call. Only spaces are taken. */
const HIDDEN = /&#(?!(?:0{0,8}(?:9|10|13|32|160)|x0{0,8}(?:9|a|d|20|a0));)/i;

export function readsOutside(sheet: string): boolean {
  if (REACHES.test(sheet) || HIDDEN.test(sheet)) return true;
  // Each bracket inside the value of an attribute: the name before it.
  let quote = '';
  let inTag = false;
  for (let i = 0; i < sheet.length; i += 1) {
    const ch = sheet[i] as string;
    if (quote === '') {
      if (!inTag && ch === '<') {
        if (sheet.startsWith('<!--', i)) {
          const end = sheet.indexOf('-->', i + 4);
          if (end < 0) return true;
          i = end + 2;
        } else if (sheet.startsWith('<![CDATA[', i)) {
          const end = sheet.indexOf(']]>', i);
          if (end < 0) return true;
          i = end + 2;
        } else inTag = true;
      } else if (inTag && ch === '>') inTag = false;
      else if (inTag && (ch === '"' || ch === "'")) quote = ch;
      continue;
    }
    if (ch === quote) quote = '';
    else if (ch === '(') {
      let end = i;
      while (end > 0 && /\s/.test(sheet[end - 1] as string)) end -= 1;
      let start = end;
      while (
        start > 0 &&
        end - start < 80 &&
        /[^\s()[\]{}"'=<>,+*/|@$!;]/.test(sheet[start - 1] as string)
      ) {
        start -= 1;
      }
      const name = sheet.slice(start, end).split('::').at(-1) ?? '';
      if (name !== '' && !HARMLESS.has(name)) return true;
    }
  }
  return false;
}
