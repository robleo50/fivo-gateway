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
