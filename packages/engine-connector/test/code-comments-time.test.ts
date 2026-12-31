import { describe, expect, it } from 'vitest';
import { lex } from '../src/code/tokens';

// The tokenizer runs in the hub's change check for any script an agent sends, whatever the
// switch of the script reader says. It once looked for the end of the line again for each
// comment: 280 KB of comments on one line held the hub for 13 s.
describe('comments on one long line', () => {
  it('280 KB of them take well under a second', () => {
    const start = performance.now();
    expect(lex('/**/'.repeat(70 * 1024))).toMatchObject({ toks: [], bad: false });
    expect(performance.now() - start).toBeLessThan(1_000);
  });

  it('a line end inside a comment ends the line, one after it does not count twice', () => {
    const ended = (code: string) => lex(code).toks.at(-1)?.nl === true;
    expect(ended('a /* x \n y */ b')).toBe(true);
    expect(ended('a /* x */ b\nc /* y */ d')).toBe(false);
    expect(ended('a /* x */ b')).toBe(false);
  });
});

// A `/` where a value is wanted may start a regular expression. Its end was looked for up to the
// end of the line again for each of them: 280 KB of `(/[` held the hub for 14 to 21 s.
describe('regular expressions that do not end, on one long line', () => {
  const SIZE = 280 * 1024;
  const fill = (unit: string, end = ''): string =>
    unit.repeat(Math.floor((SIZE - end.length) / unit.length)) + end;

  // Far above what they take (well under 0.1 s), far below what they took.
  it.each([
    ['(/[', fill('(/[')],
    ['=/[', fill('=/[')],
    ['return /[', fill('return /[')],
    ['/=[', fill('/=[')],
    ['}/[', fill('}/[')],
    ['(/[ and a line end behind a backslash', fill('(/[\\\n')],
    ['(/[ with an end on the last characters', fill('(/[', ']/')],
    ['[[hidden: without an end', fill('[[hidden:')],
  ])('280 KB of %s', (_name, code) => {
    expect(code.length).toBeGreaterThan(SIZE - 16);
    for (const options of [{}, { strict: true }]) {
      const start = performance.now();
      lex(code, options);
      expect(performance.now() - start).toBeLessThan(2_000);
    }
  });

  it('a search that meets an earlier one ends where that one ended, by its own state', () => {
    const texts = (code: string) => lex(code).toks.map((tok) => tok.v);
    // The first search ends in a `[...]` that stays open; the second is outside it and ends.
    expect(texts('(/[(/a/')).toEqual(['(', '/', '[', '(', '']);
    expect(texts('(/[(/[(/a/g)')).toEqual(['(', '/', '[', '(', '/', '[', '(', '', ')']);
    // The control: none of them ends on its line.
    expect(texts('(/[(/a\n/')).toEqual(['(', '/', '[', '(', '/', 'a', '/']);
    // How far the script reader looked ahead in vain is counted as before: 5 + 2.
    const code = '(/[(/a';
    expect(lex(code, { strict: true, maxLookahead: 7 }).toks).toHaveLength(6);
    expect(lex(code, { strict: true, maxLookahead: 6 }).toks).toHaveLength(4);
  });
});
