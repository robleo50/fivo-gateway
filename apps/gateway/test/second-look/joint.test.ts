import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ENGINE_READ_WAIT_MS } from '@fivo/protocol';
import type { ScreenedColumn } from '@fivo/protocol';
import type { Logger } from '../../src/log';
import { secondLookFolder } from '../../src/second-look/files';
import { secondLookOf } from '../../src/second-look/joint';
import { SCREEN_TIME, applySecondLook } from '../../src/supporting-database-screen';
import type { SecondLook } from '../../src/supporting-database-screen';

// M30 L6 part C: the second look as a screen uses it. A look that did not take place, for any
// reason and also for want of time, is said and is never a pass. The programs here are made up:
// the real process has its own tests (second-look.test.ts).

const here = import.meta.dirname;
let state: string;
const logs: string[] = [];
const note = (event: string, fields?: Record<string, unknown>): void =>
  void logs.push(JSON.stringify([event, fields]));
const log: Logger = { info: note, warn: note, error: note };
const program = (name: string, code: string): string[] => {
  const file = path.join(state, `${name}.cjs`);
  fs.writeFileSync(file, code);
  return [process.execPath, file];
};
const answering = (name: string, answer: unknown): string[] =>
  program(name, `process.stdout.write(${JSON.stringify(JSON.stringify(answer))})`);

beforeAll(() => {
  state = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo joint '));
  const folder = secondLookFolder(state);
  fs.mkdirSync(folder, { recursive: true });
  fs.copyFileSync(path.join(here, 'model.onnx'), path.join(folder, 'model_quint8.onnx'));
  fs.copyFileSync(path.join(here, 'tokenizer.json'), path.join(folder, 'tokenizer.json'));
});
afterAll(() => fs.rmSync(state, { recursive: true, force: true }));

const column = (name: string): ScreenedColumn => ({
  column: name,
  type: 'text',
  kind: 'text',
  cleared: true,
  label: 'code',
  reasons: ['shape'],
  words: ['ZQWORD', 'OTHER'],
});

describe('the second look of a screen', () => {
  it('done: one verdict a column, in order', async () => {
    const look = secondLookOf(state, log, {
      program: answering('good', {
        v: 1,
        lists: [
          { blocked: false, marked: 0 },
          { blocked: true, marked: 2 },
        ],
      }),
    });
    const answer = await applySecondLook([column('a'), column('b')], look);
    expect(answer.state).toBe('done');
    expect(answer.columns.map((c) => [c.cleared, c.reasons])).toEqual([
      [true, ['shape']],
      [false, ['second_look']],
    ]);
  });

  it('without the model’s files it is not available', async () => {
    const answer = await applySecondLook(
      [column('a')],
      secondLookOf(path.join(state, 'nothing-here'), log),
    );
    expect(answer.state).toBe('not_available');
  });

  it('a program that is slow, crashes or answers something else is failed, never done', async () => {
    const programs = {
      slow: program('slow', 'setTimeout(() => {}, 60000)'),
      crash: program('crash', 'process.exit(3)'),
      odd: answering('odd', { v: 1, lists: [] }),
    };
    for (const [name, run] of Object.entries(programs)) {
      const started = performance.now();
      const answer = await applySecondLook(
        [column('a')],
        secondLookOf(state, log, { program: run }),
        1_500,
      );
      expect(answer.state, name).toBe('failed');
      expect(performance.now() - started, name).toBeLessThan(10_000);
    }
    expect(logs.join('\n')).toContain('supporting_database.second_look_failed');
    expect(logs.join('\n')).toContain('timeout');
    // The log says which, and no word.
    expect(logs.join('\n')).not.toMatch(/ZQWORD|OTHER/);
  });

  it('with no time left it is not started, and says failed', async () => {
    let calls = 0;
    const look: SecondLook = (columns) => {
      calls += 1;
      return Promise.resolve({ status: 'done', blocked: columns.map(() => false) });
    };
    expect((await applySecondLook([column('a')], look, 0)).state).toBe('failed');
    expect(calls).toBe(0);
    // Control: with time it is asked and passes.
    expect((await applySecondLook([column('a')], look, 1_000)).state).toBe('done');
    expect(calls).toBe(1);
  });

  it('a screen ends before the hub stops waiting, with time for the look', () => {
    expect(SCREEN_TIME.wholeMs).toBeLessThan(ENGINE_READ_WAIT_MS);
    expect(SCREEN_TIME.connectMs + SCREEN_TIME.databaseMs).toBeLessThan(SCREEN_TIME.wholeMs);
  });
});
