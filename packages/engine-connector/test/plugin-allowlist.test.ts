/**
 * M32 R1b (openspec change engine-plugin-watch, task 2.2): the allow-list entries of the five
 * calls to an engine's Fivo plugin, exact. Made-up data only.
 */
import { describe, expect, it } from 'vitest';
import {
  PLUGIN_CATALOGUE,
  PLUGIN_RULES_MAX_BYTES,
  READ_CALLS,
  READ_CATALOGUE,
  RuntimeAllowList,
  RuntimeAllowListError,
  findEnginePlugin,
  pluginReader,
  pluginRulesBodyFits,
  pluginRulesRequest,
  readCalls,
  runtimeCalls,
} from '../src/index';
import type { RequestSpec } from '../src/index';

const CH = '0c000000-0000-4000-8000-00000000c00a';
const SIG = 'A'.repeat(86);
const BASE = '/api/extensions/fivo';
const allow = new RuntimeAllowList();
const passes = (spec: RequestSpec): string => allow.check(spec).id;
const refused = (spec: RequestSpec): void =>
  void expect(() => allow.check(spec), JSON.stringify(spec).slice(0, 120)).toThrow(
    RuntimeAllowListError,
  );
const lineage = { channel_id: CH, message_id: '5', limit: '50' };

describe('the five calls of the contract', () => {
  it('lets exactly the five calls pass', () => {
    expect(passes({ method: 'GET', path: `${BASE}/status` })).toBe('plugin-status');
    expect(
      passes({ method: 'GET', path: `${BASE}/records`, query: { after: '0', limit: '500' } }),
    ).toBe('plugin-records');
    expect(passes(pluginRulesRequest('{"format":1}', SIG))).toBe('plugin-rules');
    expect(passes({ method: 'GET', path: `${BASE}/lineage/next`, query: lineage })).toBe(
      'plugin-lineage-next',
    );
    expect(passes({ method: 'GET', path: `${BASE}/lineage/previous`, query: lineage })).toBe(
      'plugin-lineage-previous',
    );
    const ids = [...readCalls().map((call) => call.id), ...runtimeCalls().map((call) => call.id)];
    expect(ids.filter((id) => id.startsWith('plugin-')).sort()).toEqual([
      'plugin-lineage-next',
      'plugin-lineage-previous',
      'plugin-records',
      'plugin-rules',
      'plugin-status',
    ]);
    // No other entry names the plugin's folder.
    const paths = [...readCalls(), ...runtimeCalls()].map((call) => call.path);
    expect(paths.filter((path) => path.includes('/extensions/fivo')).sort()).toEqual([
      `${BASE}/lineage/next`,
      `${BASE}/lineage/previous`,
      `${BASE}/records`,
      `${BASE}/rules`,
      `${BASE}/status`,
    ]);
    expect(PLUGIN_CATALOGUE['plugin.pass']).toEqual(['plugins', 'pluginStatus', 'pluginRecords']);
    expect(READ_CATALOGUE['read.message_lineage']).toEqual([
      'pluginLineageNext',
      'pluginLineagePrevious',
    ]);
    expect(READ_CALLS.pluginRecords.method).toBe('GET');
  });

  it('asks for text/plain, the only type the plugin offers', () => {
    const calls = [...readCalls(), ...runtimeCalls()].filter((c) => c.path.includes('/fivo/'));
    expect(calls).toHaveLength(5);
    expect(calls.map((c) => c.accept)).toEqual(calls.map(() => 'text/plain'));
  });

  it('refuses everything beside them', () => {
    const get = (path: string, query?: Record<string, string>): RequestSpec => ({
      method: 'GET',
      path,
      ...(query === undefined ? {} : { query }),
    });
    for (const spec of [
      get(`${BASE}`),
      get(`${BASE}/`),
      get(`${BASE}/rules`),
      get(`${BASE}/status/`),
      get(`${BASE}/status`, { verbose: 'true' }),
      get(`${BASE}/records`),
      get(`${BASE}/records`, { after: '0' }),
      get(`${BASE}/records`, { limit: '500' }),
      get(`${BASE}/records`, { after: '0', limit: '501' }),
      get(`${BASE}/records`, { after: '0', limit: '0' }),
      get(`${BASE}/records`, { after: '-1', limit: '10' }),
      get(`${BASE}/records`, { after: '01', limit: '10' }),
      get(`${BASE}/records`, { after: '0', limit: '10', delete: 'true' }),
      get(`${BASE}/lineage`, lineage),
      get(`${BASE}/lineage/all`, lineage),
      get(`${BASE}/lineage/next`, { ...lineage, limit: '201' }),
      get(`${BASE}/lineage/next`, { ...lineage, message_id: '0' }),
      get(`${BASE}/lineage/next`, { ...lineage, channel_id: 'channel-1' }),
      get(`${BASE}/lineage/next`, { channel_id: CH, message_id: '5' }),
      get(`${BASE}/lineage/previous`, { ...lineage, content: 'true' }),
      get('/api/extensions/fivo2/status'),
      get(`${BASE}/switch`),
      { method: 'POST', path: `${BASE}/status` },
      { method: 'DELETE', path: `${BASE}/records`, query: { after: '0', limit: '500' } },
      { method: 'PUT', path: `${BASE}/rules`, body: pluginRulesRequest('{}', SIG).body },
      { method: 'POST', path: `${BASE}/rules` },
      { ...pluginRulesRequest('{}', SIG), query: { force: 'true' } },
      { ...pluginRulesRequest('{}', SIG), path: `${BASE}/rules/` },
      { method: 'POST', path: `${BASE}/rules`, body: { kind: 'channel-xml', text: '<channel/>' } },
      { method: 'POST', path: `${BASE}/switch`, body: pluginRulesRequest('{}', SIG).body },
    ] as RequestSpec[]) {
      refused(spec);
    }
  });

  it('takes a rules body of exactly text and sig', () => {
    const body = (value: unknown): RequestSpec => ({
      method: 'POST',
      path: `${BASE}/rules`,
      body: { kind: 'plugin-rules-json', text: JSON.stringify(value) },
    });
    expect(pluginRulesBodyFits(JSON.stringify({ text: '{}', sig: SIG }))).toBe(true);
    for (const value of [
      { text: '{}' },
      { sig: SIG },
      { text: '{}', sig: SIG, mode: 'refuse' },
      { text: '{}', sig: 'short' },
      { text: { format: 1 }, sig: SIG },
      { text: 'x'.repeat(PLUGIN_RULES_MAX_BYTES + 1), sig: SIG },
      [{ text: '{}', sig: SIG }],
      'text',
    ]) {
      refused(body(value));
    }
    refused({
      method: 'POST',
      path: `${BASE}/rules`,
      body: { kind: 'plugin-rules-json', text: 'not json' },
    });
    // The text travels as it is: the body is the two fields and nothing is rewritten.
    const odd = '{ "format" : 1,\n "version":2 }';
    expect(JSON.parse(pluginRulesRequest(odd, SIG).body?.text ?? '')).toEqual({
      text: odd,
      sig: SIG,
    });
  });

  it('finds the plugin in the plugin list by its path or its name, and nothing else', async () => {
    const list = (entries: { name: string; path: string }[]) => ({
      map: {
        entry: entries.map((meta) => ({
          string: meta.name,
          'com.mirth.connect.model.PluginMetaData': meta,
        })),
      },
    });
    const calls: string[] = [];
    const reader = (body: unknown) =>
      pluginReader(
        {
          call: (spec) => {
            calls.push(spec.path);
            return Promise.resolve({ status: 200, body: JSON.stringify(body) });
          },
        },
        { maxAnswerBytes: 1_000_000 } as never,
      );
    const pruner = { name: 'Data Pruner', path: 'datapruner' };
    expect(await findEnginePlugin(reader(list([pruner])))).toBe(false);
    expect(await findEnginePlugin(reader({ map: null }))).toBe(false);
    expect(await findEnginePlugin(reader(list([pruner, { name: 'Fivo', path: 'fivo' }])))).toBe(
      true,
    );
    expect(
      await findEnginePlugin(reader(list([{ name: 'Fivo Helper', path: 'fivohelper' }]))),
    ).toBe(false);
    expect(new Set(calls)).toEqual(new Set(['/api/extensions/plugins']));
    // The reader of the pass has the pass's three calls and no other.
    await expect(reader({}).json('users')).rejects.toThrow();
  });
});
