import { describe, expect, it } from 'vitest';
import { matchReadCall, runRead } from '../src/index';
import type { ReadLimits } from '../src/index';
import { definitionXmlOf } from './helpers/definition-xml';

// A fake Mirth that answers 404 to any startDate or endDate ending in Z, as real 4.0.1 and
// 4.5.2 servers do, and counts otherwise.
const LIMITS = {
  maxPage: 100,
  maxItems: 500,
  maxCodeChars: 10_000,
  maxTextChars: 10_000,
  maxContentChars: 10_000,
  maxAnswerBytes: 1_000_000,
  maxDefinitionBytes: 1_000_000,
} as ReadLimits;
const CH = '11111111-2222-3333-4444-555555555555';
const MIRTH_FORM = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+0000$/;

function fakeMirth() {
  const dates: string[] = [];
  return {
    dates,
    call: (spec: { path: string; query?: Record<string, string> }) => {
      const query = spec.query ?? {};
      if (spec.path.endsWith('/messages/count')) {
        for (const key of ['startDate', 'endDate']) {
          const value = query[key];
          if (value === undefined) continue;
          dates.push(value);
          if (value.endsWith('Z')) return Promise.resolve({ status: 404, body: '' });
        }
        return Promise.resolve({ status: 200, body: '7' });
      }
      if (spec.path === '/api/channels') return Promise.resolve({ status: 200, body: '{}' });
      if (spec.path.endsWith('/metadata') || spec.path.includes('Metadata'))
        return Promise.resolve({ status: 200, body: '{"map":{}}' });
      if (spec.path === `/api/channels/${CH}`)
        return Promise.resolve({
          status: 200,
          body: definitionXmlOf({ channel: { id: CH, name: 'made-up', enabled: true } }),
        });
      return Promise.resolve({ status: 200, body: '{}' });
    },
  };
}

const FROM = Date.UTC(2026, 11, 17, 10, 0, 0);
const TO = Date.UTC(2026, 11, 17, 11, 0, 0);

describe('Mirth time form on the query', () => {
  it('fivo_count_messages sends from and to as +0000', async () => {
    const t = fakeMirth();
    const out = await runRead(
      t,
      'read.message_counts',
      { channel_id: CH, from: FROM, to: TO },
      LIMITS,
    );
    expect(out.total).toBe(7);
    expect(t.dates.length).toBeGreaterThan(0);
    for (const d of t.dates) expect(d).toMatch(MIRTH_FORM);
    expect(t.dates[0]).toBe('2026-12-17T10:00:00.000+0000');
  });

  it('fivo_analyze_channel counts the last 24 hours with +0000', async () => {
    const t = fakeMirth();
    const now = () => Date.UTC(2026, 11, 17, 12, 0, 0);
    const out = await runRead(t, 'read.analyze_channel', { channel_id: CH }, LIMITS, now);
    expect(t.dates).toEqual(['2026-12-16T12:00:00.000+0000']);
    const codes = (out.findings as { code: string }[]).map((f) => f.code);
    expect(codes).not.toContain('no_recent_traffic');
  });

  it('the allow-list refuses the Z form and accepts the +0000 form', () => {
    const path = `/api/channels/${CH}/messages/count`;
    const m = (startDate: string) =>
      matchReadCall({ method: 'GET', path, query: { startDate } })?.id;
    expect(m('2026-12-17T10:00:00.000Z')).toBeUndefined();
    expect(m('2026-12-17T10:00:00.000+0000')).toBe('read-message-count');
    const e = (endDate: string) => matchReadCall({ method: 'GET', path, query: { endDate } })?.id;
    expect(e('2026-12-17T10:00:00.000Z')).toBeUndefined();
    expect(e('2026-12-17T10:00:00.000+0000')).toBe('read-message-count');
  });
});
