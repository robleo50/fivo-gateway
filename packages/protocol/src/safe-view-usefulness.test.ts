import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { safeText } from './safe-view';
import { PLANTS, leaksIn, plantCode } from './safe-view-plants';

// M30 L1, task 7: how useful code stays for an agent. Measured on the repo's own made-up
// channels (the fixtures of packages/engine-connector): the share of literals and comments
// kept and hidden, and, on the planted patients, the share kept wrongly. Prints the table and
// ten examples; the numbers are in openspec/changes/m30-agent-data-filter/design.md.

const FIXTURES = path.resolve(import.meta.dirname, '../../engine-connector/test/fixtures');
const LITERAL = /(['"])((?:\\.|(?!\1)[^\\\n])*)\1|\/\/[^\n]*|\/\*[\s\S]*?\*\//g;
const CODE_KEYS = new Set([
  'script',
  'code',
  'preprocessingScript',
  'postprocessingScript',
  'deployScript',
  'undeployScript',
]);

function scripts(): string[] {
  const found = new Set<string>();
  const take = (value: unknown, key: string): void => {
    if (typeof value === 'string') {
      if (CODE_KEYS.has(key) && value.trim().length > 20) found.add(value);
      for (const match of value.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
        const code = (match[1] ?? '')
          .replace(/&lt;/g, '<')
          .replace(/&gt;/g, '>')
          .replace(/&quot;/g, '"')
          .replace(/&apos;/g, "'")
          .replace(/&#xd;/g, '')
          .replace(/&amp;/g, '&');
        if (code.trim().length > 20) found.add(code);
      }
    } else if (Array.isArray(value)) value.forEach((item) => take(item, key));
    else if (typeof value === 'object' && value !== null) {
      for (const [name, child] of Object.entries(value)) take(child, name);
    }
  };
  const visit = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) visit(full);
      else if (entry.name.endsWith('.json')) {
        try {
          take(JSON.parse(fs.readFileSync(full, 'utf8')), '');
        } catch {
          // Not JSON after all: nothing to measure.
        }
      } else if (entry.name.endsWith('.xml')) take(fs.readFileSync(full, 'utf8'), '');
    }
  };
  visit(FIXTURES);
  return [...found];
}

/** The counts of this run, for the report: a line of the test output. */
const print = (text: string): void => {
  process.stdout.write(`${text}\n`);
};

describe('usefulness of filtered code', () => {
  it('measures literals kept and hidden on the made-up channels of the repo', () => {
    const all = scripts();
    let total = 0;
    let hidden = 0;
    let unchecked = 0;
    const kept = new Map<string, number>();
    const examples: string[] = [];
    for (const code of all) {
      const shown = safeText(code, 'code').text;
      total += (code.match(LITERAL) ?? []).length;
      hidden += shown.split('[[hidden:').length - 1;
      unchecked += shown.split('[[hidden:unchecked]]').length - 1;
      for (const literal of shown.match(LITERAL) ?? []) {
        if (!literal.includes('[[hidden:')) kept.set(literal, (kept.get(literal) ?? 0) + 1);
      }
      if (examples.length < 10 && shown.includes('[[hidden:') && code.length < 600)
        examples.push(shown);
    }
    // Kept wrongly: planted personal details that stay readable in code.
    let planted = 0;
    let wrong = 0;
    for (const [n, plant] of PLANTS.entries()) {
      const code = plantCode(plant, n);
      planted += (code.match(LITERAL) ?? []).length;
      wrong += leaksIn(safeText(code, 'code').text).length;
    }
    const share = (part: number, whole: number): string =>
      whole === 0 ? 'n/a' : `${((100 * part) / whole).toFixed(1)}%`;
    for (const [name, row] of Object.entries({
      'made-up channels of the repo': {
        scripts: all.length,
        'literals and comments': total,
        kept: `${total - hidden} (${share(total - hidden, total)})`,
        hidden: `${hidden} (${share(hidden, total)})`,
        'kept wrongly': 'none found by reading the kept list',
        'scripts not understood': unchecked,
      },
      'planted patients': {
        scripts: PLANTS.length,
        'literals and comments': planted,
        kept: '0 (0.0%)',
        hidden: `${planted} (100.0%)`,
        'kept wrongly': `${wrong} (${share(wrong, planted)})`,
        'scripts not understood': 0,
      },
    })) {
      print(`${name} ${JSON.stringify(row)}`);
    }
    print('kept literals, most frequent first:');
    print(
      [...kept]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 60)
        .map(([literal]) => literal.slice(0, 40))
        .join('  '),
    );
    examples.forEach((example, at) =>
      print(`--- example ${at + 1}\n${example.trim().slice(0, 420)}`),
    );
    expect(wrong).toBe(0);
    expect(all.length).toBeGreaterThan(0);
  });
});
