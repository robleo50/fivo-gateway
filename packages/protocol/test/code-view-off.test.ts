import { describe, expect, it } from 'vitest';
import {
  CODE_VIEWS,
  CODE_VIEW_OPENED,
  CODE_VIEW_RELEASED,
  codeViewOf,
  hiddenTextIn,
  readJsonSchema,
  restoreHidden,
  safeAnswer,
  safeReadResult,
  safeScopeOf,
  safeText,
} from '../src/index';
import type { ReadCommand, SafeKind } from '../src/index';
import { plantedSample } from '../src/safe-view-plants';

// D-282 (openspec/changes/m38-code-view): the code view is not released, by the code. This file
// replaces nothing: it runs what is built. The closed answers are held byte for byte by
// code-view-closed.test.ts; here every entry that takes a view gives them for each view. All
// text is made up. That no built program holds a way round: apps/api/test/code-view-off.test.ts.

const NOW = (): number => 0;
/** Texts an open view would show, those of finding C-1 among them. */
const TEXTS: readonly [SafeKind, string][] = [
  ['code', "var t = 'PANEL-22'; // sends the glucose panel on\nreturn 12345;"],
  ['code', 'var who = "Zimbleton\\nQuorvath";'],
  ['sql', "SELECT A_B FROM LAB_X WHERE C_D = 'PANEL-22' -- glucose"],
  ['folder', '/data/zimble/out'],
  ['label', 'PANEL-22'],
  ['setting_name', 'zimble.setting'],
  ['template', '<a><b>${x}</b><c>PANEL-22</c></a>'],
  ['html', '<p>QUORVATH,\n   ZIMBLETON</p><p>Zimbleton<br/>Quorvath</p>'],
  ['html', '<p>February&nbsp;3,&nbsp;1931</p><p>Dr.&nbsp;Quorvath</p><!-- glucose -->'],
];
const open = CODE_VIEWS.filter((view) => view !== 'closed');

describe('the code view is not released', () => {
  it('the constant is false, and a stored or received word is closed', () => {
    expect(CODE_VIEW_RELEASED).toBe(false);
    for (const view of CODE_VIEWS) expect(codeViewOf(view)).toBe('closed');
  });

  it('every entry of the filter reads any view as closed', () => {
    for (const [kind, text] of TEXTS) {
      const closed = safeText(text, kind, NOW);
      expect(closed.hidden, text).toBeGreaterThan(0);
      for (const view of open) {
        expect(safeText(text, kind, NOW, view), `${kind} ${view}`).toEqual(closed);
        if (kind !== 'code' && kind !== 'label') continue;
        expect(hiddenTextIn(view).show(text, kind)).toBe(closed.text);
        expect(hiddenTextIn(view).restore(closed.text, text, kind)).toBe(text);
        expect(restoreHidden(closed.text, text, kind, NOW, view)).toBe(text);
      }
    }
  });

  it('every read on the list gives the closed answer, on the gateway’s path and on the api’s', () => {
    let fields = 0;
    for (const command of Object.keys(CODE_VIEW_OPENED) as ReadCommand[]) {
      const { value } = plantedSample(readJsonSchema(command), () => undefined);
      const code = (node: unknown): unknown => {
        if (typeof node === 'string') return "x = 'PANEL-22'; // glucose";
        if (Array.isArray(node)) return node.map(code);
        if (typeof node !== 'object' || node === null) return node;
        return Object.fromEntries(Object.entries(node).map(([key, one]) => [key, code(one)]));
      };
      const answer = code(value) as Record<string, unknown>;
      const scope = safeScopeOf(command, () => readJsonSchema(command));
      const closed = safeReadResult(command, answer, NOW);
      expect(closed.hidden, command).toBeGreaterThan(0);
      for (const view of open) {
        expect(safeReadResult(command, answer, NOW, view), command).toEqual(closed);
        expect(safeAnswer(answer, scope, NOW, view), command).toEqual(
          safeAnswer(answer, scope, NOW),
        );
      }
      fields += CODE_VIEW_OPENED[command as keyof typeof CODE_VIEW_OPENED].length;
    }
    process.stdout.write(`[m38-off] ${fields} opened fields closed in ${open.join(', ')}\n`);
  });
});
