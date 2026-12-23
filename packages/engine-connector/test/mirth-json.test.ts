import { describe, expect, it } from 'vitest';
import { mapEntries } from '../src/reads/mirth-json';

describe('mapEntries', () => {
  it('reads an empty map, written as the wrapper alone, as no entry', () => {
    for (const body of [
      { map: null },
      { map: '' },
      { map: {} },
      { map: { entry: [] } },
      { 'linked-hash-map': null },
      {},
      null,
    ]) {
      expect(mapEntries(body), JSON.stringify(body)).toEqual([]);
    }
  });

  it('still reads one entry, many entries and a plain object', () => {
    expect(mapEntries({ map: { entry: { string: ['a', 'one'] } } })).toEqual([
      { key: 'a', value: 'one' },
    ]);
    expect(
      mapEntries({ map: { entry: [{ string: ['a', 'one'] }, { string: 'n', int: 0 }] } }),
    ).toEqual([
      { key: 'a', value: 'one' },
      { key: 'n', value: 0 },
    ]);
    // A plain object whose own key is called map, beside another: its entries are kept.
    expect(mapEntries({ map: null, other: 1 })).toEqual([
      { key: 'map', value: null },
      { key: 'other', value: 1 },
    ]);
  });
});
