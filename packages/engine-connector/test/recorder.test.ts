import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { Recorder, allowedCalls, toShape } from '../src';
import type { MirthResponse } from '../src';

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function outDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'fivo-probe-test-'));
  dirs.push(dir);
  return dir;
}

function readAll(dir: string): string {
  return readdirSync(dir)
    .map((file) => `${file}\n${readFileSync(path.join(dir, file), 'utf8')}`)
    .join('\n');
}

function response(
  body: string,
  headers: MirthResponse['headers'],
  id = 'server-about',
): MirthResponse {
  const call = allowedCalls('a').find((entry) => entry.id === id);
  if (call === undefined) throw new Error('no such call');
  return { call, status: 200, headers, body, connectMs: 1.234, responseMs: 5.678 };
}

function recorder(dir: string, secrets: string[] = []): Recorder {
  return new Recorder({
    outDir: dir,
    phase: 'a',
    target: 'https://127.0.0.1:8443',
    fingerprint: 'AA',
    serverId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
    secrets,
  });
}

describe('toShape', () => {
  it('keeps field names and types and replaces every value', () => {
    expect(
      toShape({
        name: 'Made-up Clinic ADT',
        count: 42,
        ratio: 0.75,
        enabled: true,
        nothing: null,
        nested: { description: 'made-up text', ids: ['x1', 'x2', 'x3'] },
      }),
    ).toEqual({
      name: 'string',
      count: 0,
      ratio: 0.5,
      enabled: false,
      nothing: null,
      nested: { description: 'string', ids: ['string'] },
    });
  });

  it('records one entry per distinct element shape, not one per item', () => {
    const shape = toShape([{ a: 'one' }, { a: 'two' }, { a: 'three', b: 7 }]);
    expect(shape).toEqual([{ a: 'string', b: 0 }, { a: 'string' }]);
  });

  it('hides field names that are data: ids, free text, and names repeated as values', () => {
    const shape = toShape({
      '11111111-2222-4333-8444-555555555555': 1,
      'Made-up Clinic ADT': 2,
      SecretChannel: { name: 'x' },
      list: [{ name: 'SecretChannel' }],
    });
    const written = JSON.stringify(shape);
    expect(written).not.toContain('11111111');
    expect(written).not.toContain('Made-up Clinic');
    expect(written).not.toContain('SecretChannel');
    expect(written).toContain('<key>');
  });
});

describe('Recorder', () => {
  it('never writes a value it was given', () => {
    const dir = outDir();
    const sentinels = [
      'SENTINEL-CHANNEL-NAME',
      'SENTINEL description text',
      'sentinel-user-name',
      'SENTINEL|MESSAGE|CONTENT',
      'sentinel-cookie-value',
      'sentinel-realm',
      '/sentinel/location',
      '987654321',
      '1234.5678',
    ];
    const body = JSON.stringify({
      list: {
        channel: [
          { name: sentinels[0], description: sentinels[1], lastModifiedBy: sentinels[2] },
          { name: 'other', revision: 987654321, load: 1234.5678 },
        ],
        message: { raw: { content: sentinels[3] } },
      },
    });
    const rec = recorder(dir);
    rec.record(
      'a01-json',
      response(body, {
        'content-type': 'application/json; charset=sentinel-charset',
        'set-cookie': [`JSESSIONID=${sentinels[4]}; Path=/api`],
        'www-authenticate': `Basic realm="${sentinels[5]}"`,
        location: sentinels[6],
        'x-other': 'sentinel-other-header',
      }),
    );
    rec.record('a02-text', response(sentinels[3] ?? '', { 'content-type': 'text/plain' }));
    rec.record(
      'a03-html',
      response(`<html>${sentinels[0]}</html>`, { 'content-type': 'text/html' }),
    );
    rec.record(
      'a04-broken',
      response(`{"name": "${sentinels[0]}"`, { 'content-type': 'application/json' }),
    );
    rec.record('a05-odd-type', response('x', { 'content-type': sentinels[1] }));
    rec.finish();

    const written = readAll(dir);
    for (const sentinel of [...sentinels, 'sentinel-charset', 'sentinel-other-header']) {
      expect(written).not.toContain(sentinel);
    }
    // What is written instead: names, types, status, timing.
    const json = JSON.parse(readFileSync(path.join(dir, 'a01-json.json'), 'utf8')) as {
      shape: unknown;
      headers: unknown;
      timing: unknown;
    };
    expect(json.headers).toEqual({
      'content-type': 'application/json',
      'set-cookie': '<present>',
      location: '<present>',
      'www-authenticate': '<present>',
    });
    expect(json.timing).toEqual({ connectMs: 1.2, responseMs: 5.7 });
    expect(json.shape).toEqual({
      list: {
        channel: [
          { name: 'string', description: 'string', lastModifiedBy: 'string' },
          { name: 'string', revision: 0, load: 0.5 },
        ],
        message: { raw: { content: 'string' } },
      },
    });
    expect(readdirSync(dir).sort()).toEqual([
      'a01-json.json',
      'a02-text.json',
      'a03-html.json',
      'a04-broken.json',
      'a05-odd-type.json',
      'summary.md',
    ]);
  });

  it('refuses to write a file that would hold a credential value', () => {
    const dir = outDir();
    const rec = recorder(dir, ['made-up-user', 'made-up-password']);
    // A credential used as a field name is the one way a value could reach a shape.
    const body = JSON.stringify({ 'made-up-password': 1 });
    expect(() =>
      rec.record('a01-leak', response(body, { 'content-type': 'application/json' })),
    ).toThrow(/credential value/);
    rec.finish('step failed for made-up-user with made-up-password');
    const written = readAll(dir);
    expect(written).not.toContain('made-up-user');
    expect(written).not.toContain('made-up-password');
    expect(readdirSync(dir)).toEqual(['summary.md']);
    // The summary is still written, with the values blanked.
    expect(written).toContain('FAILED: step failed for <redacted> with <redacted>');
  });

  it('accepts only plain call names, so a name can never be a path', () => {
    const rec = recorder(outDir());
    expect(() => rec.record('../escape', response('', {}))).toThrow();
    expect(() => rec.record('Has Space', response('', {}))).toThrow();
  });
});
