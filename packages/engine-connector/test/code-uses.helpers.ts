import { readCodeUses } from '../src/code';
import type { CodeUse, CodeUses, CodeUsesInput, ConnectorInput, StepInput } from '../src/code';

// Helpers of the script reader's tests. Every host is 192.0.2.x, 198.51.100.x or
// example.invalid; every channel, table and name is made up.

export const step = (number: number, text: string, more: Partial<StepInput> = {}): StepInput => ({
  number,
  type: 'script',
  on: true,
  text,
  ...more,
});
export const connector = (number: number, more: Partial<ConnectorInput> = {}): ConnectorInput => ({
  number,
  on: true,
  rules: [],
  steps: [],
  responseSteps: [],
  scripts: [],
  ...more,
});
export const channel = (more: Partial<CodeUsesInput> = {}): CodeUsesInput => ({
  scripts: [],
  connectors: [connector(0), connector(1)],
  templates: [],
  globalScripts: [],
  ...more,
});
/** A channel whose destination 2 is a JavaScript Writer with this script. */
export const writer = (text: string, more: Partial<CodeUsesInput> = {}): CodeUsesInput =>
  channel({
    connectors: [connector(0), connector(2, { scripts: [{ kind: 'connector_script', text }] })],
    ...more,
  });

/** One use in a line: `database write 192.0.2.10:5432/results [queue] found @3`. */
export function said(use: CodeUse): string {
  const a = use.address;
  let where = a.scheme === undefined ? '' : `${a.scheme}://`;
  where += a.host ?? '';
  if (a.instance !== undefined) where += `\\${a.instance}`;
  if (a.port !== undefined) where += `:${a.port}`;
  if (a.database !== undefined) where += `/${a.database}`;
  where += a.path ?? a.folder ?? a.channel ?? a.channelId ?? '';
  const tables =
    use.kind === 'database'
      ? `[${[...use.tables, ...(use.tablesNotKnown > 0 ? [`?${use.tablesNotKnown}`] : [])].join(',')}]`
      : '';
  return [
    use.kind,
    use.operation,
    where,
    tables,
    use.sure,
    use.oneOf ? 'one_of' : '',
    use.reason ?? '',
    use.variable === undefined ? '' : `(${use.variable})`,
    use.on ? '' : 'off',
    use.place.template === undefined ? '' : `in ${use.place.template}`,
    `@${use.line ?? '-'}`,
  ]
    .filter((part) => part !== '')
    .join(' ');
}
export const lines = (result: CodeUses): string[] => result.uses.map(said);
export const usesOf = (text: string, more: Partial<CodeUsesInput> = {}): string[] =>
  lines(readCodeUses(writer(text, more)));
/** The state of the one script: `no_use`, `uses`, `not_read:reason`. */
export const stateOf = (result: CodeUses): string =>
  result.scripts
    .map((s) => (s.reason === undefined ? s.state : `${s.state}:${s.reason}`))
    .join(',');
export const scriptState = (text: string, more: Partial<CodeUsesInput> = {}): string =>
  stateOf(readCodeUses(writer(text, more)));
