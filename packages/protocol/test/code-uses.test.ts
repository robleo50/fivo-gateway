import { describe, expect, it } from 'vitest';
import {
  CODE_LIMITS,
  codeItem,
  codeItemSchema,
  codeUseSchema,
  codeUsesPayloadSchema,
  configBodySchema,
  engineConfigSchema,
  gatewayFeatureMinimum,
  makeEnvelope,
  parseEnvelope,
  readCodeUse,
  splitCodeItems,
} from '../src/index';
import type { CodeUseItem, ReadCode } from '../src/index';

// M35 O2, task 2.3: the `code_uses` frame. Made-up hosts and names.

const CHANNEL = '0b0b0b0b-0000-4000-8000-000000000001';
const use: CodeUseItem = {
  place: { kind: 'transformer', connector: 2, step: [1, 0], template: 'openResults' },
  line: 3,
  on: true,
  kind: 'database',
  operation: 'write',
  address: { host: '192.0.2.10', port: 5432, database: 'results' },
  tables: ['queue', 'lab.orders'],
  tables_not_known: 0,
  sure: 'found',
  one_of: false,
};
const none = { values: 0, uses: 0, tables: 0, alternatives: 0 };
const read = (more: Partial<ReadCode> = {}): ReadCode => ({
  scripts: [
    { place: { kind: 'transformer', connector: 2, step: [1, 0] }, on: true, state: 'uses' },
  ],
  uses: [readCodeUse(use)],
  dropped: none,
  ...more,
});
const head = { channel_id: CHANNEL, revision: 4, reader_version: 1 };

describe('one item', () => {
  it('carries the reader’s answer and comes back the same', () => {
    const item = codeItem(head, read());
    expect(item).toEqual({
      state: 'read',
      ...head,
      scripts: [
        { place: { kind: 'transformer', connector: 2, step: [1, 0] }, on: true, state: 'uses' },
      ],
      uses: [use],
      dropped: { ...none, scripts: 0 },
    });
    expect(codeItemSchema.parse(item)).toEqual(item);
    expect(readCodeUse(use)).toMatchObject({ tablesNotKnown: 0, oneOf: false });
  });

  it('every text has a pattern and a length, and every object is closed', () => {
    type Def = { type: string; [key: string]: unknown };
    const defOf = (schema: unknown): Def => (schema as { _zod: { def: Def } })._zod.def;
    let texts = 0;
    let objects = 0;
    const walk = (schema: unknown, path: string): void => {
      const def = defOf(schema);
      const checks = ((def.checks as unknown[]) ?? []).map((one) => defOf(one));
      if (def.type === 'string') {
        texts += 1;
        const kinds = checks.map((one) => one.check);
        expect(kinds, path).toContain('max_length');
        expect(kinds, path).toContain('string_format');
      } else if (def.type === 'object') {
        objects += 1;
        expect(defOf(def.catchall).type, path).toBe('never');
        for (const [key, inner] of Object.entries(def.shape as object))
          walk(inner, `${path}.${key}`);
      } else if (def.type === 'array') walk(def.element, `${path}[]`);
      else if (def.type === 'optional') walk(def.innerType, path);
      else if (def.type === 'union') (def.options as unknown[]).forEach((one) => walk(one, path));
      else expect(['number', 'boolean', 'enum', 'literal'], path).toContain(def.type);
    };
    walk(codeItemSchema, 'item');
    expect(texts).toBe(12);
    expect(objects).toBe(8);
  });

  it.each([
    ['a host with a space', { address: { host: 'a b' } }],
    ['a login in a host', { address: { host: 'nobody:nothing@192.0.2.1' } }],
    ['a query in a path', { address: { host: '192.0.2.1', path: '/v1?a=b' } }],
    ['a key nobody knows', { address: { user: 'nobody' } }],
    ['a statement for a table', { tables: ["queue WHERE a = 'b'"] }],
    ['a word that is not on the list', { kind: 'printer' }],
    ['a text beside a known address', { variable: 'db' }],
    ['a free text', { text: 'x' }],
  ])('refuses %s, and the gateway counts it', (_name, change) => {
    const odd = { ...use, ...change };
    expect(codeUseSchema.safeParse(odd).success).toBe(false);
    const item = codeItem(head, read({ uses: [odd as unknown as ReadCode['uses'][number]] }));
    // The first two fields of the wire that have another name in the reader are absent here.
    expect(item.uses).toEqual([]);
    expect(item.dropped.uses).toBe(1);
  });

  it('nothing is cut: a name one letter too long is not sent', () => {
    const long = 'a'.repeat(129);
    expect(codeUseSchema.safeParse({ ...use, address: { database: long } }).success).toBe(false);
    expect(codeUseSchema.safeParse({ ...use, address: { database: long.slice(1) } }).success).toBe(
      true,
    );
  });

  it('an item over its limit loses its last uses, and says how many', () => {
    const tables = Array.from({ length: 50 }, (_, i) => `${'t'.repeat(100)}_${i}`);
    const uses = Array.from({ length: 500 }, () => readCodeUse({ ...use, tables }));
    const item = codeItem(head, read({ uses }));
    expect(new TextEncoder().encode(JSON.stringify(item)).length).toBeLessThanOrEqual(
      CODE_LIMITS.maxItemBytes,
    );
    expect(item.uses.length).toBeGreaterThan(50);
    expect(item.uses.length + item.dropped.uses).toBe(500);
    expect(codeItemSchema.safeParse(item).success).toBe(true);
  });
});

describe('the frames', () => {
  it('hold several channels, each frame far below the 4 MiB of the link', () => {
    const uses = Array.from({ length: 500 }, () => readCodeUse(use));
    const items = Array.from({ length: 25 }, () => codeItem(head, read({ uses })));
    const frames = splitCodeItems('eng-1', items);
    expect(frames.length).toBeGreaterThan(1);
    expect(frames.flatMap((frame) => frame.items)).toHaveLength(25);
    for (const frame of frames) {
      const envelope = makeEnvelope('code_uses', frame, 1_000);
      const text = JSON.stringify(envelope);
      expect(text.length).toBeLessThan(CODE_LIMITS.maxFrameBytes + 1_024);
      expect(parseEnvelope(JSON.parse(text)).type).toBe('code_uses');
    }
    expect(splitCodeItems('eng-1', [])).toEqual([]);
  });

  it('one bad item does not cost the frame: the hub checks the items one by one', () => {
    const frame = { engine_id: 'eng-1', items: [{ odd: true }, codeItem(head, read())] };
    expect(codeUsesPayloadSchema.safeParse(frame).success).toBe(true);
    expect(frame.items.map((one) => codeItemSchema.safeParse(one).success)).toEqual([false, true]);
    expect(codeUsesPayloadSchema.safeParse({ ...frame, more: 1 }).success).toBe(false);
  });

  it('a channel that was not read says why with a fixed word', () => {
    const item = { state: 'not_read', channel_id: CHANNEL, reader_version: 1 };
    expect(codeItemSchema.safeParse({ ...item, reason: 'bad_answer' }).success).toBe(true);
    expect(codeItemSchema.safeParse({ ...item, reason: 'connect to 192.0.2.1' }).success).toBe(
      false,
    );
  });
});

describe('the config switch', () => {
  it('is absent unless given, and an older schema would refuse it', () => {
    const engine = {
      engine_id: 'eng-1',
      base_url: 'https://engine.example.invalid:8443',
      fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
      server_id: 'made-up',
    };
    expect(Object.keys(engineConfigSchema.parse(engine))).not.toContain('code_uses');
    expect(engineConfigSchema.parse({ ...engine, code_uses: true }).code_uses).toBe(true);
    expect(
      engineConfigSchema
        .omit({ code_uses: true })
        .strict()
        .safeParse({ ...engine, code_uses: true }).success,
    ).toBe(false);
    expect(configBodySchema.shape.engines).toBeDefined();
    expect(gatewayFeatureMinimum('code_uses')).toBe('999.0.0');
  });
});
