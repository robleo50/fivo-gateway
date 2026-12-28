/**
 * M10 AC5: the masked comparison of two channel (or code template) definitions, for
 * `fivo_compare_backups`. It runs where the plain definitions are (the api, after the backup
 * store has opened them in memory) and returns only:
 *
 * - `details`: the fields of AC2a's channel parser (channel.ts `channelDetails`, which never
 *   reads a connector user name or password and masks hosts, paths and descriptions) that
 *   differ, before and after;
 * - `code`: each script, filter rule or transformer step whose code differs, as a line diff of
 *   the code after `maskCode`, so a literal that looks like a password is never shown;
 * - `changed_paths`: the path (object keys and list positions only, never a value) of every
 *   other value that differs, so a changed password shows up as "this changed", not as what.
 *
 * Never raw XML or JSON, never an unmasked value. Bounded: lists are cut and say so.
 */
import { channelDetails, channelOf, connectorsOf, elementCode, elementsOf } from './channel';
import { maskCode, maskText, MASK } from './mask';
import { int, isObj, obj, str, unwrap } from './mirth-json';
import type { Obj } from './mirth-json';
import { channelSecretValues } from './secret-keys';

export const COMPARE_LIMITS = {
  maxDetails: 500,
  maxCode: 200,
  maxLinesPerCode: 200,
  maxPaths: 500,
  /** LCS cells for one code diff; above it only the counts are given. */
  maxDiffCells: 4_000_000,
  maxTextChars: 500,
  maxCodeChars: 64 * 1024,
} as const;

export interface DiffLine {
  op: '+' | '-';
  text: string;
}

export interface CodeChange {
  location: string;
  change: 'added' | 'removed' | 'changed';
  lines_added: number;
  lines_removed: number;
  lines: DiffLine[];
  truncated: boolean;
}

export interface DefinitionComparison {
  kind: 'channel' | 'code_template';
  identical: boolean;
  details: { field: string; before: unknown; after: unknown }[];
  code: CodeChange[];
  changed_paths: string[];
  truncated: boolean;
}

type Scalar = string | number | boolean | null;

/** Flattens a parsed (already masked) details object into field -> scalar. */
function flatten(value: unknown, prefix: string, into: Map<string, Scalar>): void {
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      const key =
        isObj(item) && 'meta_data_id' in item
          ? `meta_data_id=${String(item.meta_data_id)}`
          : String(index);
      flatten(item, `${prefix}[${key}]`, into);
    });
    return;
  }
  if (isObj(value)) {
    for (const [key, inner] of Object.entries(value)) {
      flatten(inner, prefix === '' ? key : `${prefix}.${key}`, into);
    }
    return;
  }
  into.set(prefix, (value ?? null) as Scalar);
}

/** The code of every script location of a channel, unmasked (only ever compared, never returned). */
function channelCodeLocations(channel: Obj): Map<string, string> {
  const found = new Map<string, string>();
  const put = (location: string, code: unknown) => {
    if (typeof code === 'string' && code !== '') found.set(location, code);
  };
  put('deploy', channel.deployScript);
  put('undeploy', channel.undeployScript);
  put('preprocessor', channel.preprocessingScript);
  put('postprocessor', channel.postprocessingScript);
  const { source, destinations } = connectorsOf(channel);
  for (const connector of [{ ...source, metaDataId: source.metaDataId ?? 0 }, ...destinations]) {
    const id = int(connector.metaDataId) ?? 0;
    put(`connector ${id} script`, obj(connector.properties).script);
    const parts: [string, unknown][] = [
      ['filter rule', connector.filter],
      ['transformer step', connector.transformer],
      ['response transformer step', connector.responseTransformer],
    ];
    for (const [label, part] of parts) {
      elementsOf(part).forEach((element, index) => {
        put(`connector ${id} ${label} ${index}`, elementCode(element));
      });
    }
  }
  return found;
}

/** Keys whose values are code: compared through `code`, so left out of `changed_paths`. */
const CODE_KEYS = new Set([
  'deployScript',
  'undeployScript',
  'preprocessingScript',
  'postprocessingScript',
  'script',
  'code',
  'mapping',
  'condition',
]);

/** Paths (keys and positions only) of every leaf that differs. Never a value. */
function changedPaths(a: unknown, b: unknown, path: string, into: string[], max: number): void {
  if (into.length > max) return;
  if (isObj(a) && isObj(b)) {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const key of [...keys].sort()) {
      if (CODE_KEYS.has(key)) continue;
      changedPaths(a[key], b[key], path === '' ? key : `${path}.${key}`, into, max);
    }
    return;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    const length = Math.max(a.length, b.length);
    for (let index = 0; index < length; index++) {
      changedPaths(a[index], b[index], `${path}[${index}]`, into, max);
    }
    return;
  }
  if (JSON.stringify(a) !== JSON.stringify(b)) into.push(path === '' ? '(root)' : path);
}

/** A line diff of two masked texts (LCS), bounded. */
export function lineDiff(
  before: string,
  after: string,
  maxLines: number = COMPARE_LIMITS.maxLinesPerCode,
): { lines: DiffLine[]; added: number; removed: number; truncated: boolean } {
  const a = before === '' ? [] : before.split('\n');
  const b = after === '' ? [] : after.split('\n');
  const lines: DiffLine[] = [];
  let added = 0;
  let removed = 0;
  let truncated = false;
  const push = (line: DiffLine) => {
    if (line.op === '+') added++;
    else removed++;
    if (lines.length < maxLines) lines.push({ op: line.op, text: line.text.slice(0, 500) });
    else truncated = true;
  };
  if ((a.length + 1) * (b.length + 1) > COMPARE_LIMITS.maxDiffCells) {
    // Too big to align: the counts only, no lines.
    const left = new Set(a);
    const right = new Set(b);
    return {
      lines: [],
      added: b.filter((line) => !left.has(line)).length,
      removed: a.filter((line) => !right.has(line)).length,
      truncated: true,
    };
  }
  const width = b.length + 1;
  const table = new Uint32Array((a.length + 1) * width);
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      table[i * width + j] =
        a[i] === b[j]
          ? (table[(i + 1) * width + j + 1] ?? 0) + 1
          : Math.max(table[(i + 1) * width + j] ?? 0, table[i * width + j + 1] ?? 0);
    }
  }
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      i++;
      j++;
    } else if (
      j < b.length &&
      (i >= a.length || (table[i * width + j + 1] ?? 0) >= (table[(i + 1) * width + j] ?? 0))
    ) {
      push({ op: '+', text: b[j] as string });
      j++;
    } else {
      push({ op: '-', text: a[i] as string });
      i++;
    }
  }
  return { lines, added, removed, truncated };
}

function compareCode(
  before: Map<string, string>,
  after: Map<string, string>,
  values: readonly string[] = [],
): { code: CodeChange[]; truncated: boolean } {
  const code: CodeChange[] = [];
  let truncated = false;
  const locations = [...new Set([...before.keys(), ...after.keys()])];
  for (const location of locations) {
    const a = before.get(location);
    const b = after.get(location);
    // Compared unmasked, so a change inside a masked literal still counts as a change.
    if (a === b) continue;
    if (code.length >= COMPARE_LIMITS.maxCode) {
      truncated = true;
      break;
    }
    // Masked whole, then cut: a login cut in two would not be seen as one.
    const shown = (text: string | undefined): string =>
      text === undefined
        ? ''
        : maskCode(text, MASK, values).text.slice(0, COMPARE_LIMITS.maxCodeChars);
    const maskedA = shown(a);
    const maskedB = shown(b);
    const diff = lineDiff(maskedA, maskedB);
    code.push({
      location,
      change: a === undefined ? 'added' : b === undefined ? 'removed' : 'changed',
      lines_added: diff.added,
      lines_removed: diff.removed,
      lines: diff.lines,
      truncated: diff.truncated,
    });
  }
  return { code, truncated };
}

function compareDetails(
  before: Map<string, Scalar>,
  after: Map<string, Scalar>,
): { details: DefinitionComparison['details']; truncated: boolean } {
  const details: DefinitionComparison['details'] = [];
  let truncated = false;
  for (const field of [...new Set([...before.keys(), ...after.keys()])]) {
    // The parser's own count of what it masked is not a field of the definition.
    if (field === 'masked' || field.endsWith('.masked')) continue;
    const a = before.get(field) ?? null;
    const b = after.get(field) ?? null;
    if (a === b) continue;
    if (details.length >= COMPARE_LIMITS.maxDetails) {
      truncated = true;
      break;
    }
    details.push({ field, before: a, after: b });
  }
  return { details, truncated };
}

const NO_EXTRAS = {
  state: null,
  connectorCounters: new Map(),
  channelCounters: null,
  metadataColumns: [],
  connectorNames: new Map(),
};

/** Throws on text that is not JSON: the caller maps it to a fixed code. */
function parse(definition: string): unknown {
  return JSON.parse(definition) as unknown;
}

/** Two channel definitions (the engine's JSON), compared and masked. */
export function compareChannelDefinitions(before: string, after: string): DefinitionComparison {
  const a = parse(before);
  const b = parse(after);
  const limits = {
    maxCodeChars: COMPARE_LIMITS.maxCodeChars,
    maxTextChars: COMPARE_LIMITS.maxTextChars,
  };
  const detailsA = new Map<string, Scalar>();
  const detailsB = new Map<string, Scalar>();
  flatten(channelDetails(a, NO_EXTRAS, limits), '', detailsA);
  flatten(channelDetails(b, NO_EXTRAS, limits), '', detailsB);
  const details = compareDetails(detailsA, detailsB);
  const code = compareCode(channelCodeLocations(channelOf(a)), channelCodeLocations(channelOf(b)), [
    // Either side's passwords, on both sides.
    ...new Set([...channelSecretValues(channelOf(a)), ...channelSecretValues(channelOf(b))]),
  ]);
  const paths: string[] = [];
  changedPaths(channelOf(a), channelOf(b), '', paths, COMPARE_LIMITS.maxPaths);
  return finish('channel', details, code, paths);
}

/** Two code template definitions, compared and masked. */
export function compareCodeTemplateDefinitions(
  before: string,
  after: string,
): DefinitionComparison {
  const a = unwrap(parse(before));
  const b = unwrap(parse(after));
  const field = (template: Obj): Map<string, Scalar> => {
    const properties = obj(template.properties);
    const name = maskText(str(template.name) ?? '').text;
    return new Map<string, Scalar>([
      ['name', name],
      ['revision', int(template.revision)],
      ['type', str(properties.type ?? template.type, 64)],
    ]);
  };
  const details = compareDetails(field(a), field(b));
  const codeOf = (template: Obj): Map<string, string> => {
    const code = obj(template.properties).code ?? template.code;
    return typeof code === 'string' && code !== '' ? new Map([['code', code]]) : new Map();
  };
  const code = compareCode(codeOf(a), codeOf(b));
  const paths: string[] = [];
  changedPaths(a, b, '', paths, COMPARE_LIMITS.maxPaths);
  return finish('code_template', details, code, paths);
}

function finish(
  kind: DefinitionComparison['kind'],
  details: { details: DefinitionComparison['details']; truncated: boolean },
  code: { code: CodeChange[]; truncated: boolean },
  paths: string[],
): DefinitionComparison {
  const pathsTruncated = paths.length > COMPARE_LIMITS.maxPaths;
  const changed = paths.slice(0, COMPARE_LIMITS.maxPaths).map((path) => maskPath(path));
  return {
    kind,
    identical: details.details.length === 0 && code.code.length === 0 && changed.length === 0,
    details: details.details,
    code: code.code,
    changed_paths: changed,
    truncated: details.truncated || code.truncated || pathsTruncated,
  };
}

/**
 * A path is made of the definition's object keys, never its values. Keys of a Mirth
 * definition are field names; should one ever look like a credential it is masked too.
 */
function maskPath(path: string): string {
  const masked = maskText(path).text;
  return masked.length > 300 ? `${masked.slice(0, 300)}${MASK}` : masked;
}
