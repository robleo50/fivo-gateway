import { describe, expect, it } from 'vitest';
import {
  COMPLIANCE_CHECK_TITLES,
  ENGINE_FAMILIES,
  KNOWN_ENGINE_FLAWS,
  knownEngineFlawEntryProblems,
  knownEngineFlawsOf,
} from '../src/index';
import type { KnownEngineFlawEntry, KnownEngineFlawList } from '../src/index';

// M25 K1 (openspec change known-flaw-finding): the published-flaws list and its matching.
// The entries of `made` are made up; the real list is only checked for its form and for
// what it says about the two versions the change names. No test here reads today's date.

/** A made-up entry; a key given as `undefined` is left out of it. */
type Over = { [K in keyof KnownEngineFlawEntry]?: KnownEngineFlawEntry[K] | undefined };
const entry = (over: Over): KnownEngineFlawEntry => {
  const merged: Record<string, unknown> = {
    id: 'MADE-UP-0001',
    family: 'mirth',
    to: '4.9.0',
    severity: 'high',
    source: 'https://flaws.example.invalid/MADE-UP-0001',
    readOn: '2026-01-15',
    ...over,
  };
  for (const key of Object.keys(merged)) if (merged[key] === undefined) delete merged[key];
  return merged as unknown as KnownEngineFlawEntry;
};
const made = (...entries: Over[]): KnownEngineFlawList => ({
  lookedAt: '2026-01-15',
  entries: entries.map(entry),
});
const idsOf = (family: string, version: string, list: KnownEngineFlawList) =>
  knownEngineFlawsOf(family, version, list).map((e) => e.id);

describe('the published-flaws list (M25 K1)', () => {
  it('holds only well-formed entries: a public id, a family, a bound, a severity, a source and the day it was read', () => {
    expect(KNOWN_ENGINE_FLAWS.lookedAt).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    for (const e of KNOWN_ENGINE_FLAWS.entries) {
      expect([e.id, knownEngineFlawEntryProblems(e)]).toEqual([e.id, []]);
      expect(ENGINE_FAMILIES).toContain(e.family);
      // Read no later than the day the list was last looked at.
      expect(e.readOn <= KNOWN_ENGINE_FLAWS.lookedAt).toBe(true);
    }
    // One entry per id and family.
    const keys = KNOWN_ENGINE_FLAWS.entries.map((e) => `${e.family}|${e.id}`);
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('says what was read on 22 Dec 2026 for Mirth 4.5.2, and holds no OIE entry', () => {
    expect(
      knownEngineFlawsOf('mirth', '4.5.2').map((e) => [e.id, e.severity, e.fixedIn ?? null]),
    ).toEqual([
      ['CVE-2026-78224', 'high', '4.7.2'],
      ['CVE-2026-82578', 'high', '4.7.2'],
      ['CVE-2026-82583', 'high', '4.7.2'],
    ]);
    expect(idsOf('mirth', '4.7.2', KNOWN_ENGINE_FLAWS)).toEqual([]);
    expect(idsOf('mirth', '4.3.0', KNOWN_ENGINE_FLAWS)).toEqual([
      'CVE-2023-37679',
      'CVE-2023-43208',
      'CVE-2026-78224',
      'CVE-2026-82578',
      'CVE-2026-82583',
    ]);
    // No primary source names an OIE version for a flaw of the engine itself yet: no entry,
    // which is silence and never "no flaws".
    expect(KNOWN_ENGINE_FLAWS.entries.filter((e) => e.family === 'oie')).toEqual([]);
    expect(idsOf('oie', '4.7.0', KNOWN_ENGINE_FLAWS)).toEqual([]);
    expect(idsOf('oie', '4.5.2', KNOWN_ENGINE_FLAWS)).toEqual([]);
  });

  it('has a title for the check that says affected, not attacked or safe', () => {
    expect(COMPLIANCE_CHECK_TITLES['engine.known_flaw']).toBe(
      'The engine version has published security flaws',
    );
  });
});

describe('knownEngineFlawsOf', () => {
  it('compares versions number by number, never as text', () => {
    const list = made({ from: '4.5.2', to: '4.10.0' });
    expect(idsOf('mirth', '4.5.2', list)).toEqual(['MADE-UP-0001']);
    expect(idsOf('mirth', '4.9.3', list)).toEqual(['MADE-UP-0001']);
    // As text '4.10.0' sorts before '4.5.2' and '4.9.3' after '4.10.0'.
    expect(idsOf('mirth', '4.10.0', list)).toEqual(['MADE-UP-0001']);
    expect(idsOf('mirth', '4.10.1', list)).toEqual([]);
    expect(idsOf('mirth', '4.5.1', list)).toEqual([]);
    // A part left out counts as 0.
    expect(idsOf('mirth', '4.10', list)).toEqual(['MADE-UP-0001']);
  });

  it('`to` includes its version, `before` does not, and `from` includes its version', () => {
    expect(idsOf('mirth', '4.9.0', made({ to: '4.9.0' }))).toEqual(['MADE-UP-0001']);
    expect(idsOf('mirth', '4.9.1', made({ to: '4.9.0' }))).toEqual([]);
    const before = made({ to: undefined, before: '4.9.0' });
    expect(idsOf('mirth', '4.8.99', before)).toEqual(['MADE-UP-0001']);
    expect(idsOf('mirth', '4.9.0', before)).toEqual([]);
    const from = made({ to: undefined, from: '4.9.0' });
    expect(idsOf('mirth', '4.9.0', from)).toEqual(['MADE-UP-0001']);
    expect(idsOf('mirth', '4.8.0', from)).toEqual([]);
  });

  it('the same version number on the other family does not match', () => {
    const list = made({ family: 'mirth', from: '4.7.0', to: '4.7.0' });
    expect(idsOf('mirth', '4.7.0', list)).toEqual(['MADE-UP-0001']);
    expect(idsOf('oie', '4.7.0', list)).toEqual([]);
    expect(idsOf('unknown', '4.7.0', list)).toEqual([]);
    expect(idsOf('MIRTH', '4.7.0', list)).toEqual([]);
  });

  it('a version text that cannot be read matches nothing', () => {
    const list = made({});
    for (const text of ['', '4.5.x', 'v4.5.2', '4.5.2-SNAPSHOT', 'latest']) {
      expect(idsOf('mirth', text, list)).toEqual([]);
    }
  });

  it('sorts the highest severity first, then by id, and counts an id once', () => {
    const list = made(
      { id: 'MADE-UP-0003', severity: 'low' },
      { id: 'MADE-UP-0002', severity: 'critical' },
      { id: 'MADE-UP-0004', severity: 'high' },
      { id: 'MADE-UP-0001', severity: 'high' },
      { id: 'MADE-UP-0001', severity: 'medium' },
    );
    expect(knownEngineFlawsOf('mirth', '4.5.2', list).map((e) => [e.id, e.severity])).toEqual([
      ['MADE-UP-0002', 'critical'],
      ['MADE-UP-0001', 'high'],
      ['MADE-UP-0004', 'high'],
      ['MADE-UP-0003', 'low'],
    ]);
  });

  it('an entry without a source, a read date or a bound is refused and matches nothing', () => {
    const bad: [Over, string][] = [
      [{ source: '' }, 'source'],
      [{ source: 'http://flaws.example.invalid/x' }, 'source'],
      [{ readOn: '' }, 'readOn'],
      [{ readOn: '15 Jan 2026' }, 'readOn'],
      [{ readOn: '2026-13-45' }, 'readOn'],
      [{ to: undefined }, 'no_bound'],
      [{ to: '4.9.0', before: '4.9.1' }, 'to_and_before'],
      [{ to: 'all' }, 'to'],
      [{ fixedIn: 'next' }, 'fixedIn'],
      [{ id: '' }, 'id'],
      [{ id: 'x'.repeat(65) }, 'id'],
      [{ severity: 'none' as never }, 'severity'],
    ];
    for (const [over, problem] of bad) {
      expect([over, knownEngineFlawEntryProblems(entry(over))]).toEqual([over, [problem]]);
      expect(idsOf('mirth', '4.5.2', made(over))).toEqual([]);
    }
    expect(knownEngineFlawEntryProblems(entry({}))).toEqual([]);
  });
});
