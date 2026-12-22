import { describe, expect, it } from 'vitest';
import {
  CONTENT_SEARCH_TEXT_PATTERN,
  CONTENT_SEARCH_VALUE_PATTERN,
  readArgsSchemas,
} from '../src/engine-reads';

// M20 U7a, fix round 1: a search text with a control character is invalid input at the api
// (400), by the same pattern the gateway's allow-list holds, not a failed read (503).

const CH = '11111111-2222-4333-8444-555555555555';
const list = readArgsSchemas['read.message_list'];
const CONTROL = ['\n', '\r', '\t', '\u0000', '\u001b', '\u007f', '\u0085', '\u009f'];

describe('the content search text (M20 U7a)', () => {
  it('is the gateway allow-list’s pattern: 1 to 500 characters, no control character', () => {
    expect(CONTENT_SEARCH_TEXT_PATTERN.source).toBe('^[^\\p{Cc}]{1,500}$');
    expect(CONTENT_SEARCH_TEXT_PATTERN.flags).toBe('u');
    expect(CONTENT_SEARCH_VALUE_PATTERN.source).toBe('^[^\\p{Cc}]{0,500}$');
    expect(CONTENT_SEARCH_VALUE_PATTERN.flags).toBe('u');
  });

  it('a made-up text passes in each search field', () => {
    for (const args of [
      { text_search: 'MADE-UP 0042 – ünïcode' },
      { text_search: 'x'.repeat(500) },
      { content_search: { types: ['raw'], text: 'made-up text' } },
      { metadata_search: { column: 'SOURCE', operator: '=', value: '' } },
      { metadata_search: { column: 'SOURCE', operator: 'CONTAINS', value: 'made-up' } },
    ]) {
      expect(list.safeParse({ channel_id: CH, ...args }).success, JSON.stringify(args)).toBe(true);
    }
  });

  it('a control character is refused in each search field', () => {
    for (const control of CONTROL) {
      const text = `made${control}up`;
      for (const args of [
        { text_search: text },
        { text_search: control },
        { content_search: { types: ['raw'], text } },
        { metadata_search: { column: 'SOURCE', operator: '=', value: text } },
      ]) {
        expect(list.safeParse({ channel_id: CH, ...args }).success, JSON.stringify(args)).toBe(
          false,
        );
      }
    }
    expect(list.safeParse({ channel_id: CH, text_search: 'x'.repeat(501) }).success).toBe(false);
    expect(list.safeParse({ channel_id: CH, text_search: '' }).success).toBe(false);
  });
});
