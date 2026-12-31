/**
 * M10 AC2a: the read part of the gateway allow-list is generated from the read catalogue,
 * holds GETs only, and refuses every method, path, query and body it does not generate.
 * Also the masking rules. Fake data only.
 */
import { describe, expect, it } from 'vitest';
import {
  MASK,
  READ_CALLS,
  ACCESS_CATALOGUE,
  PLUGIN_CATALOGUE,
  READ_CATALOGUE,
  RuntimeAllowList,
  RuntimeAllowListError,
  connectorMapXml,
  maskCode,
  maskText,
  readCalls,
  runtimeCalls,
} from '../src/index';
import type { Method, RequestSpec } from '../src/index';

const CH = '11111111-2222-4333-8444-555555555555';
const TPL = '0bbbbbbb-cccc-4ddd-8eee-ffffffffffff';
const ALL_SENSITIVE = ['server_log', 'message_content'];
const PEM_BEGIN = ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ');
const PEM_END = ['-----END', 'PRIVATE', 'KEY-----'].join(' ');

/** A request each read call accepts: placeholders filled, required query keys set. */
function sample(call: (typeof READ_CALLS)[keyof typeof READ_CALLS]): RequestSpec {
  const path = call.path
    .replace('{channelId}', CH)
    .replace('{codeTemplateId}', TPL)
    .replace('{alertId}', TPL)
    .replace('{messageId}', '9')
    .replace('{attachmentId}', 'made-up-att-1');
  const query: Record<string, string> = {};
  // M20 U7a: the content search call is told apart from the plain list by a search key.
  if (call.id === 'read-message-search') query.textSearch = 'FAKE-SEARCH';
  for (const [key, rule] of Object.entries(call.query)) {
    if ('fixed' in rule) query[key] = rule.fixed;
    else if (rule.required)
      query[key] =
        key === 'offset' || key === 'metaDataId'
          ? '0'
          : key === 'propertyKeys'
            ? 'enabled'
            : key === 'name'
              ? 'Server startup'
              : key === 'startDate'
                ? '2026-11-21T00:00:00.000+0000'
                : // M32 R1: the plugin's lineage calls name a channel in the query.
                  key === 'channel_id'
                  ? CH
                  : '20';
  }
  return { method: 'GET', path, ...(Object.keys(query).length > 0 ? { query } : {}) };
}

const open = new RuntimeAllowList({ sensitiveReads: () => ALL_SENSITIVE });
const closed = new RuntimeAllowList();

describe('read allow-list, generated from the catalogue', () => {
  it('adds GETs only, with no body, each named by a read command', () => {
    const named = new Set(
      // M13 CC4: the access pass names its calls in its own catalogue.
      // M32 R1: and so does the plugin pass.
      [
        ...Object.values(READ_CATALOGUE),
        ...Object.values(ACCESS_CATALOGUE),
        ...Object.values(PLUGIN_CATALOGUE),
      ]
        .flat()
        .map((key) => READ_CALLS[key].id),
    );
    const calls = readCalls();
    expect(calls.length).toBe(named.size);
    for (const call of calls) {
      expect(call.method).toBe('GET');
      expect(call.body).toBe('none');
      expect(named.has(call.id)).toBe(true);
    }
    // The runtime list from M4/M5, with the three controls of M10 AC6a at its end.
    expect(runtimeCalls().map((call) => call.id)).toEqual([
      'login',
      'logout',
      'server-id',
      'server-version',
      'system-stats',
      'channel-statuses',
      'channel-statistics',
      'channel-status',
      'start-channel',
      'stop-channel',
      'pause-channel',
      'resume-channel',
      'deploy-channel',
      'undeploy-channel',
      // M10 AC6a: halt and the two connector controls.
      'halt-channel',
      'start-connector',
      'stop-connector',
      // M10 AC6a: the PUT of a person's rollback.
      'update-channel',
      // M10 AC6b2a: the PUT of an agent's code template update.
      'update-code-template',
      'update-global-scripts',
      'update-configuration-map',
      'update-server-settings',
      // M20 U8c: one engine alert: change or rollback, create, and the two switches.
      'update-engine-alert',
      'create-engine-alert',
      'enable-engine-alert',
      'disable-engine-alert',
      'create-channel',
      // M10 AC6b1: an agent's enable, initial state, reprocess and clear statistics.
      'set-channel-enabled',
      'set-channel-initial-state',
      'reprocess-message',
      'clear-channel-statistics',
      // M32 R1: one signed rule set to the engine's Fivo plugin.
      'plugin-rules',
      // M15: the two certificate store PUTs, for the session's store writer only.
      'write-tls-local-certificates',
      'write-tls-trusted-certificates',
    ]);
  });

  it('M10 AC6a: halt and the connector controls, as Mirth 4.5.2 names them; a metaDataId that is not a non-negative integer is refused', () => {
    // POST /channels/{channelId}/_halt, POST /channels/{channelId}/connector/{metaDataId}/_start
    // and _stop, each with the optional boolean query returnErrors: checked against the test
    // engine's OpenAPI document (version 4.5.2, operations haltChannel, startConnector and
    // stopConnector; metaDataId is an int32 path parameter).
    const R = { returnErrors: 'true' };
    const open = new RuntimeAllowList();
    expect(open.check({ method: 'POST', path: `/api/channels/${CH}/_halt`, query: R }).id).toBe(
      'halt-channel',
    );
    for (const action of ['start', 'stop']) {
      for (const metaDataId of ['0', '1', '7', '42', '2147483647']) {
        expect(
          open.check({
            method: 'POST',
            path: `/api/channels/${CH}/connector/${metaDataId}/_${action}`,
            query: R,
          }).id,
          metaDataId,
        ).toBe(`${action}-connector`);
      }
    }
    const refused: string[] = [];
    for (const metaDataId of [
      '-1',
      '1.5',
      '01',
      '+1',
      '1e3',
      '0x1',
      'one',
      '',
      ' 1',
      '1 ',
      '%31',
      '2147483648',
      '99999999999',
      '1/../2',
      'NaN',
    ]) {
      for (const action of ['start', 'stop']) {
        expect(
          () =>
            open.check({
              method: 'POST',
              path: `/api/channels/${CH}/connector/${metaDataId}/_${action}`,
              query: R,
            }),
          `metaDataId "${metaDataId}"`,
        ).toThrow(RuntimeAllowListError);
      }
      refused.push(JSON.stringify(metaDataId));
    }
    process.stdout.write(
      `\nallow-list refuses a connector call whose metaDataId is: ${refused.join(', ')}\n`,
    );
    // Only start and stop, only POST, only with returnErrors=true, only a UUID channel id.
    for (const request of [
      { method: 'POST', path: `/api/channels/${CH}/connector/1/_halt`, query: R },
      { method: 'POST', path: `/api/channels/${CH}/connector/1/_pause`, query: R },
      { method: 'POST', path: `/api/channels/${CH}/connector/1/_start` },
      { method: 'GET', path: `/api/channels/${CH}/connector/1/_start`, query: R },
      { method: 'DELETE', path: `/api/channels/${CH}/connector/1` },
      { method: 'POST', path: '/api/channels/not-a-uuid/connector/1/_start', query: R },
      { method: 'POST', path: `/api/channels/${CH}/connector/1/_start/extra`, query: R },
      { method: 'POST', path: `/api/channels/${CH}/_halt` },
      { method: 'POST', path: `/api/channels/${CH}/_halt`, query: { returnErrors: 'false' } },
      { method: 'POST', path: '/api/channels/_halt', query: R },
    ] as RequestSpec[]) {
      expect(() => open.check(request), `${request.method} ${request.path}`).toThrow(
        RuntimeAllowListError,
      );
    }
  });

  it('has 36 read commands (M20 adds read.channel_definition, U3a, read.message_list, U6, read.message_attachment, U7a, and read.server_settings and read.engine_alert, U8c; M32 R1 adds read.message_lineage; M38 C0b read.connector_settings and read.document_template)', () => {
    // M30 L3 adds read.engine_database (no call to the engine's api); M30 L4a adds
    // read.message_view and read.message_trace (the gateway builds them).
    // M30 L6 adds the four read.database_* (no call to the engine's api either).
    expect(Object.keys(READ_CATALOGUE)).toHaveLength(36);
    for (const read of ['test', 'structure', 'screen', 'count'] as const) {
      expect(READ_CATALOGUE[`read.database_${read}`]).toEqual([]);
    }
  });

  it('M20 U6: the message list call takes system-field filters only, content always excluded', () => {
    const path = `/api/channels/${CH}/messages`;
    const page = { includeContent: 'false', offset: '0', limit: '51' };
    const ok: Record<string, string>[] = [
      page,
      { ...page, status: 'SENT' },
      { ...page, includedMetaDataId: '2' },
      { ...page, startDate: '2026-12-01T00:00:00.000+0000' },
      { ...page, endDate: '2026-12-02T00:00:00.000+0000' },
      { ...page, minMessageId: '10', maxMessageId: '20' },
      { ...page, limit: '101', offset: '10000' },
    ];
    for (const query of ok) {
      expect(open.check({ method: 'GET', path, query }).id, JSON.stringify(query)).toBe(
        'read-message-list',
      );
      // Not sensitive: allowed with no sensitive read turned on.
      expect(closed.check({ method: 'GET', path, query }).id).toBe('read-message-list');
    }
    const refused: Record<string, string>[] = [
      { ...page, includeContent: 'true' },
      { offset: '0', limit: '51' },
      { ...page, limit: '0' },
      { ...page, limit: '102' },
      { ...page, offset: '100000' },
      { ...page, status: 'ALL' },
      { ...page, includedMetaDataId: '1000' },
      { ...page, startDate: '2026-12-01' },
      { ...page, startDate: '2026-12-01T00:00:00.000Z' },
      { ...page, minMessageId: '-1' },
      // Not a key of the plain list or of the content search (M20 U7a) either.
      { ...page, metaDataSearch: 'x' },
      { ...page, textSearch: 'x\u0007' },
      { ...page, metaDataCaseInsensitiveSearch: 'x' },
      { ...page, textSearchMetaDataColumn: 'x' },
      { ...page, attachment: 'true' },
      { ...page, error: 'true' },
      { ...page, serverId: 'x' },
      { ...page, excludedMetaDataId: '1' },
      { ...page, minOriginalId: '1' },
      { ...page, minSendAttempts: '1' },
    ];
    for (const query of refused) {
      expect(() => open.check({ method: 'GET', path, query }), JSON.stringify(query)).toThrow(
        RuntimeAllowListError,
      );
    }
    // M20 U7a: the content search keys are the search call's, which is sensitive: refused
    // unless the engine's config turns message content on.
    const searches: Record<string, string>[] = [
      { ...page, textSearch: 'x' },
      { ...page, textSearch: 'x', textSearchRegex: 'true' },
      { ...page, rawContentSearch: 'x' },
      { ...page, sentContentSearch: 'x' },
      { ...page, channelMapContentSearch: 'x' },
      { ...page, processingErrorContentSearch: 'x' },
      { ...page, metaDataSearch: 'ORDER_CODE = FAKE-1' },
    ];
    for (const query of searches) {
      expect(open.check({ method: 'GET', path, query }).id, JSON.stringify(query)).toBe(
        'read-message-search',
      );
      expect(() => closed.check({ method: 'GET', path, query }), JSON.stringify(query)).toThrow(
        RuntimeAllowListError,
      );
    }
    expect(() =>
      open.check({
        method: 'GET',
        path,
        query: { ...page, textSearch: 'x', includeContent: 'true' },
      }),
    ).toThrow(RuntimeAllowListError);
  });

  it('the lifecycle read back takes the two fixed event names and nothing else (M20)', () => {
    const path = '/api/events';
    const base = { startDate: '2026-11-21T00:00:00.000+0000', offset: '0', limit: '500' };
    for (const name of ['Server startup', 'Server shutdown']) {
      for (const query of [
        { ...base, name },
        { ...base, name, maxEventId: '41' },
      ]) {
        expect(closed.check({ method: 'GET', path, query }).id).toBe('read-lifecycle-events');
      }
    }
    const refused: Record<string, string>[] = [
      { ...base, name: 'Login' },
      { ...base, name: 'Server' },
      { ...base, name: 'Server startup complete' },
      { ...base, name: 'server startup' },
      { ...base, name: '%' },
      { ...base, name: 'Server startup', attributeSearch: 'x' },
      { ...base, name: 'Server startup', userId: '1' },
      { ...base, name: 'Server startup', serverId: 'x' },
      { ...base, name: 'Server startup', ipAddress: '192.0.2.1' },
      { ...base, name: 'Server startup', offset: '1' },
      { ...base, name: 'Server startup', limit: '501' },
      { ...base, name: 'Server startup', startDate: '2026-11-21' },
      { name: 'Server startup', offset: '0', limit: '500' },
    ];
    for (const query of refused) {
      expect(() => closed.check({ method: 'GET', path, query }), JSON.stringify(query)).toThrow(
        RuntimeAllowListError,
      );
    }
  });

  it('accepts the sample request of every read call', () => {
    for (const call of readCalls()) {
      // M20 U8c: a second reader of a path matches only a request that names its accept type.
      const request =
        call.whenAsked === true
          ? { ...sample(call), accept: 'application/xml' as const }
          : sample(call);
      expect(open.check(request).id, call.id).toBe(call.id);
    }
  });

  it('refuses every other method on every read path', () => {
    const methods: Method[] = ['POST', 'PUT', 'DELETE', 'PATCH'];
    for (const call of readCalls()) {
      const request = sample(call);
      for (const method of methods) {
        // M20 U7b put one of these on the list on purpose: DELETE of a message's path is a
        // person's "remove one message", where content is on (message-writes.test.ts).
        if (method === 'DELETE' && call.id === 'read-message-content') {
          expect(open.check({ ...request, method }).id).toBe('messages-remove-one');
          expect(() => new RuntimeAllowList().check({ ...request, method })).toThrow(
            RuntimeAllowListError,
          );
          continue;
        }
        expect(() => open.check({ ...request, method }), `${method} ${call.id}`).toThrow(
          RuntimeAllowListError,
        );
      }
    }
  });

  it('refuses a body on a read', () => {
    for (const call of readCalls()) {
      const request = sample(call);
      for (const kind of ['channel-xml', 'message-text', 'login-form'] as const) {
        expect(() => open.check({ ...request, body: { kind, text: 'x' } })).toThrow(
          RuntimeAllowListError,
        );
      }
    }
  });

  it('refuses unknown, missing, changed and out-of-range query values', () => {
    const bad: RequestSpec[] = [
      {
        method: 'GET',
        path: `/api/channels/${CH}/messages`,
        query: { status: 'ERROR', includeContent: 'true', offset: '0', limit: '20' },
      },
      {
        method: 'GET',
        path: `/api/channels/${CH}/messages`,
        // M20 U6: SENT is a valid message list filter now; a status Mirth does not have is not.
        query: { status: 'ALL', includeContent: 'false', offset: '0', limit: '20' },
      },
      {
        method: 'GET',
        path: `/api/channels/${CH}/messages`,
        query: { status: 'ERROR', includeContent: 'false', offset: '0' },
      },
      {
        method: 'GET',
        path: `/api/channels/${CH}/messages`,
        // M20 U6: the message list asks for up to 101 (one more than its page); 102 never.
        query: { status: 'ERROR', includeContent: 'false', offset: '0', limit: '102' },
      },
      {
        method: 'GET',
        path: `/api/channels/${CH}/messages`,
        query: {
          status: 'ERROR',
          includeContent: 'false',
          offset: '0',
          limit: '20',
          serverId: 'x',
        },
      },
      { method: 'GET', path: '/api/events', query: { offset: '0', limit: '0' } },
      { method: 'GET', path: '/api/events', query: { offset: '5', limit: '20' } },
      {
        method: 'GET',
        path: '/api/events',
        query: { offset: '0', limit: '20', attributeSearch: 'x' },
      },
      {
        method: 'GET',
        path: '/api/codeTemplateLibraries',
        query: { includeCodeTemplates: 'true' },
      },
      { method: 'GET', path: '/api/codeTemplateLibraries' },
      { method: 'GET', path: '/api/extensions/dashboardstatus/connectionLogs' },
      { method: 'GET', path: `/api/channels/${CH}/messages/count`, query: { status: 'ALL' } },
      {
        method: 'GET',
        path: `/api/channels/${CH}/messages/count`,
        query: { startDate: '2026-12-10' },
      },
      { method: 'GET', path: '/api/server/settings', query: { x: '1' } },
      {
        method: 'GET',
        path: `/api/channels/${CH}/messages/9/attachments`,
        query: { includeContent: 'true' },
      },
      {
        method: 'GET',
        path: `/api/channels/${CH}`,
        query: { includeCodeTemplateLibraries: 'true' },
      },
    ];
    for (const request of bad) {
      expect(() => open.check(request), JSON.stringify(request)).toThrow(RuntimeAllowListError);
    }
  });

  it('refuses paths the catalogue does not generate, and odd ids', () => {
    const paths = [
      '/api/users/current',
      '/api/users/1',
      '/api/server/configuration',
      '/api/server/property',
      '/api/server/licenseInfo',
      '/api/databaseTasks',
      '/api/channels',
      `/api/channels/${CH}/messages/9/attachments`,
      `/api/channels/${CH}/messages/maxMessageId`,
      '/api/extensions/globalmapviewer/maps/all',
      '/api/extensions/datapruner',
      '/api/channels/not-a-uuid',
      `/api/channels/${CH}/../../users`,
      `/api/channels/${CH}/status/`,
      '/api/server/settings/',
      `/api/codeTemplates/${TPL}x`,
      `/api/channels/${CH}/messages/0`,
      `/api/channels/${CH}/messages/abc`,
      '/api/extensions/globalmapviewer/maps/global/x',
      '/server/settings',
    ];
    for (const path of paths) {
      expect(() => open.check({ method: 'GET', path }), path).toThrow(RuntimeAllowListError);
    }
  });

  it('refuses the server log and message content unless the engine turns them on', () => {
    const log = sample(READ_CALLS.serverLog);
    const content = sample(READ_CALLS.messageContent);
    expect(() => closed.check(log)).toThrow(RuntimeAllowListError);
    expect(() => closed.check(content)).toThrow(RuntimeAllowListError);
    const onlyLog = new RuntimeAllowList({ sensitiveReads: () => ['server_log'] });
    expect(onlyLog.check(log).id).toBe('read-server-log');
    expect(() => onlyLog.check(content)).toThrow(RuntimeAllowListError);
    expect(open.check(content).id).toBe('read-message-content');
  });

  it('M10 AC6b1: enable, initial state, reprocess without replace and clear statistics for one channel, as the Mirth 4.5.2 OpenAPI document names them', () => {
    // Read from the test engine's OpenAPI document (version 4.5.2):
    //   POST /channels/{channelId}/enabled/{enabled}            enabled: boolean (path)
    //   POST /channels/{channelId}/initialState/{initialState}  enum STARTED, PAUSED, STOPPED
    //   POST /channels/{channelId}/messages/{messageId}/_reprocess  messageId: int64 (path);
    //        queries replace (default false), filterDestinations, metaDataId: none is sent
    //   POST /channels/_clearStatistics  queries received, filtered, sent, error (boolean);
    //        body: channel ids mapped to metaDataId lists, a null list clears the channel
    // None of the four has a returnErrors query.
    const post = (path: string, rest: Partial<RequestSpec> = {}): RequestSpec => ({
      method: 'POST',
      path,
      ...rest,
    });
    const ALL = { received: 'true', filtered: 'true', sent: 'true', error: 'true' };
    const map = (text: string) => ({ kind: 'connector-map-xml' as const, text });
    const one = connectorMapXml(CH);
    expect(one).toBe(`<map><entry><string>${CH}</string><null/></entry></map>`);
    for (const value of ['true', 'false']) {
      expect(open.check(post(`/api/channels/${CH}/enabled/${value}`)).id).toBe(
        'set-channel-enabled',
      );
    }
    for (const state of ['STARTED', 'PAUSED', 'STOPPED']) {
      expect(open.check(post(`/api/channels/${CH}/initialState/${state}`)).id).toBe(
        'set-channel-initial-state',
      );
    }
    for (const id of ['1', '42', '9007199254740991']) {
      expect(open.check(post(`/api/channels/${CH}/messages/${id}/_reprocess`)).id).toBe(
        'reprocess-message',
      );
    }
    const clear = '/api/channels/_clearStatistics';
    expect(open.check(post(clear, { query: ALL, body: map(one) }))).toMatchObject({
      id: 'clear-channel-statistics',
      body: 'connector-map-xml',
    });
    const two = `<map><entry><string>${CH}</string><null/></entry><entry><string>${CH}</string><null/></entry></map>`;
    for (const refused of [
      // Enable and initial state: only the values Mirth names, no query, no body.
      post(`/api/channels/${CH}/enabled/TRUE`),
      post(`/api/channels/${CH}/enabled/1`),
      post(`/api/channels/${CH}/enabled/true`, { query: { returnErrors: 'true' } }),
      post(`/api/channels/not-a-uuid/enabled/true`),
      post(`/api/channels/${CH}/initialState/started`),
      post(`/api/channels/${CH}/initialState/DEPLOYED`),
      post(`/api/channels/${CH}/initialState/STOPPED`, { query: { override: 'true' } }),
      // Reprocess: never replace (true or false), never a destination filter, one message id.
      post(`/api/channels/${CH}/messages/7/_reprocess`, { query: { replace: 'true' } }),
      post(`/api/channels/${CH}/messages/7/_reprocess`, { query: { replace: 'false' } }),
      post(`/api/channels/${CH}/messages/7/_reprocess`, { query: { filterDestinations: 'true' } }),
      post(`/api/channels/${CH}/messages/7/_reprocess`, { query: { metaDataId: '1' } }),
      post(`/api/channels/${CH}/messages/0/_reprocess`),
      post(`/api/channels/${CH}/messages/07/_reprocess`),
      post(`/api/channels/${CH}/messages/9007199254740993/_reprocess`),
      post(`/api/channels/${CH}/messages/_reprocess`),
      post(`/api/channels/${CH}/messages/_reprocessWithFilter`),
      post(`/api/channels/${CH}/messages/7/_reprocess`, {
        body: { kind: 'message-text', text: 'made up' },
      }),
      // Clear statistics: exactly one channel id with a null list, all four queries, as XML.
      post(clear, { query: ALL, body: map(two) }),
      post(clear, { query: ALL, body: map('<map/>') }),
      post(clear, { query: ALL, body: map('<null/>') }),
      post(clear, { query: ALL, body: map(one.replace('<null/>', '<list><int>0</int></list>')) }),
      post(clear, { query: ALL, body: map(` ${one}`) }),
      post(clear, { query: ALL }),
      post(clear, {
        query: ALL,
        body: { kind: 'channel-json' as unknown as 'channel-xml', text: '{}' },
      }),
      post(clear, { query: { ...ALL, lifetime: 'true' }, body: map(one) }),
      post(clear, { query: { received: 'true' }, body: map(one) }),
      post(clear, { body: map(one) }),
      post('/api/channels/_clearAllStatistics', { query: ALL, body: map(one) }),
      post('/api/channels/_clearAllStatistics'),
    ]) {
      expect(
        () => open.check(refused),
        `${refused.path} ${JSON.stringify(refused.query ?? {})} ${refused.body?.text ?? ''}`,
      ).toThrow(RuntimeAllowListError);
    }
    // The body builder takes one channel id and nothing else.
    expect(() => connectorMapXml(`${CH},${CH}`)).toThrow(RuntimeAllowListError);
    expect(() => connectorMapXml('')).toThrow(RuntimeAllowListError);
  });

  it('keeps refusing the writes it refused before', () => {
    for (const request of [
      // M20: the create takes XML now (import.test.ts); its JSON form is what is refused.
      {
        method: 'POST',
        path: '/api/channels',
        body: { kind: 'channel-json' as unknown as 'channel-xml', text: '{}' },
      },
      { method: 'DELETE', path: `/api/channels/${CH}` },
      { method: 'PUT', path: `/api/channels/${CH}` },
      { method: 'POST', path: '/api/channels/_clearStatistics' },
      { method: 'POST', path: '/api/codeTemplates/_getSummary' },
      { method: 'POST', path: '/api/channels/_clearAllStatistics' },
      {
        method: 'POST',
        path: `/api/channels/${CH}/messages/9/_reprocess`,
        query: { replace: 'true' },
      },
      { method: 'POST', path: `/api/channels/${CH}/messages/_reprocess` },
      { method: 'DELETE', path: `/api/channels/${CH}/messages` },
      { method: 'PUT', path: '/api/server/settings' },
    ] as RequestSpec[]) {
      expect(() => open.check(request), `${request.method} ${request.path}`).toThrow(
        RuntimeAllowListError,
      );
    }
  });

  it('M10 AC3b and AC6a: every write is a channel or connector control a tool issues; the bulk forms and the pruner are refused', () => {
    // The writes on the list: the session's login and logout, and exactly one control per
    // tier 1 tool's command (redeploy is deploy), each with returnErrors=true.
    const writes = runtimeCalls().filter((call) => call.method !== 'GET');
    expect(
      writes.map((call) => `${call.method} ${call.path} ${JSON.stringify(call.query)}`),
    ).toEqual([
      'POST /api/users/_login {}',
      'POST /api/users/_logout {}',
      ...['start', 'stop', 'pause', 'resume', 'deploy', 'undeploy', 'halt'].map(
        (action) => `POST /api/channels/{channelId}/_${action} {"returnErrors":"true"}`,
      ),
      ...['start', 'stop'].map(
        (action) =>
          `POST /api/channels/{channelId}/connector/{metaDataId}/_${action} {"returnErrors":"true"}`,
      ),
      // The one call that changes a channel. Its one query is a time, so never an override.
      'PUT /api/channels/{channelId} {"startEdit":"{startEdit}"}',
      'PUT /api/codeTemplates/{codeTemplateId} {}',
      'PUT /api/server/globalScripts {}',
      'PUT /api/server/configurationMap {}',
      // M20 U8c: the six named server settings, the changed fields only, no query.
      'PUT /api/server/settings {}',
      // M20 U8c: one engine alert. No query on any of them, and no DELETE.
      'PUT /api/alerts/{alertId} {}',
      'POST /api/alerts {}',
      'POST /api/alerts/{alertId}/_enable {}',
      'POST /api/alerts/{alertId}/_disable {}',
      // M10 AC6b2b: an agent's import of a new channel. No query at all.
      'POST /api/channels {}',
      // M10 AC6b1: an agent's tier 3 and 4 changes.
      'POST /api/channels/{channelId}/enabled/{enabled} {}',
      'POST /api/channels/{channelId}/initialState/{initialState} {}',
      'POST /api/channels/{channelId}/messages/{messageId}/_reprocess {}',
      'POST /api/channels/_clearStatistics {"received":"true","filtered":"true","sent":"true","error":"true"}',
      // M32 R1: one signed rule set to the engine's Fivo plugin (plugin-allowlist.test.ts).
      'POST /api/extensions/fivo/rules {}',
      // M15: refused for every caller but the session's store writer (store-writer.test.ts).
      'PUT /api/tlsmanager/localCertificates {}',
      'PUT /api/tlsmanager/trustedCertificates {}',
    ]);
    // M35: exactly `startEdit`, in the one form the engines parse.
    const startEdit = '2026-12-10T08:00:00-0000';
    const put = { method: 'PUT' as const, path: `/api/channels/${CH}`, query: { startEdit } };
    // M20: the definition is written as XML. `json` keeps its name: it is the body of the
    // one allowed form.
    const json = { kind: 'channel-xml' as const, text: '<channel/>' };
    expect(open.check({ ...put, body: json })).toMatchObject({
      id: 'update-channel',
      body: 'channel-xml',
      query: { startEdit: '{startEdit}' },
    });
    for (const refused of [
      // Fivo never sets override; no query of any kind passes.
      { ...put, body: json, query: { override: 'true' } },
      { ...put, body: json, query: { override: 'false' } },
      { ...put, body: json, query: { startEdit, override: 'false' } },
      { ...put, body: json, query: { startEdit, override: 'true' } },
      { ...put, body: json, query: { startEdit, other: '1' } },
      { ...put, body: json, query: { startedit: startEdit } },
      // Never without it: the engine would take its own now and overwrite a change.
      { ...put, body: json, query: {} },
      { method: put.method, path: put.path, body: json },
      { ...put, body: json, queryList: { startEdit: [startEdit] } },
      // Another form: the engine would not parse it, and take its own now as well.
      ...[
        '',
        '2026-12-10',
        '2026-12-10T08:00:00',
        '2026-12-10T08:00:00Z',
        '2026-12-10T08:00:00.000-0000',
        '2026-12-10T08:00:00+0000',
        '2026-12-10T08:00:00 0000',
        '2026-12-10T08:00:00-0500',
        '2026-13-10T08:00:00-0000',
        '2026-02-30T08:00:00-0000',
        '2026-12-10T24:00:00-0000',
        '2026-12-10T08:00:00-0000 ',
        '2026-12-10T08:00:00-0000&override=true',
        '{startEdit}',
      ].map((value) => ({ ...put, body: json, query: { startEdit: value } })),
      // On no other call: not a template's update, a create or a control.
      {
        method: 'PUT' as const,
        path: `/api/codeTemplates/${CH}`,
        body: { kind: 'code-template-xml' as const, text: '<codeTemplate/>' },
        query: { startEdit },
      },
      { method: 'POST' as const, path: '/api/channels', body: json, query: { startEdit } },
      { method: 'POST' as const, path: `/api/channels/${CH}/_deploy`, query: { startEdit } },
      // Not without a body, not as JSON, not for an id that is not a UUID, not as POST or DELETE.
      put,
      {
        ...put,
        body: { kind: 'channel-json' as unknown as 'channel-xml', text: '{"channel":{}}' },
      },
      { ...put, path: '/api/channels/not-a-uuid', body: json },
      { ...put, path: '/api/channels', body: json },
      { method: 'POST' as const, path: `/api/channels/${CH}`, body: json },
      // M10 AC6b2b: the create is on the list for an agent's import, but never with a query
      // and never as JSON (import.test.ts).
      { method: 'POST' as const, path: '/api/channels', body: json, query: { override: 'true' } },
      { method: 'DELETE' as const, path: `/api/channels/${CH}` },
      { ...put, path: `/api/codeTemplates/${CH}`, body: json },
    ]) {
      expect(() => open.check(refused), JSON.stringify(refused)).toThrow(RuntimeAllowListError);
    }
    for (const action of ['start', 'stop', 'pause', 'resume', 'deploy', 'undeploy', 'halt']) {
      expect(
        open.check({
          method: 'POST',
          path: `/api/channels/${CH}/_${action}`,
          query: { returnErrors: 'true' },
        }).id,
      ).toBe(`${action}-channel`);
    }
    // Paths in Mirth 4.5.2's OpenAPI document (read from the test engine on 10 Dec 2026)
    // that no tool of this slice generates: each refused, whatever the query.
    const R = { returnErrors: 'true' };
    for (const request of [
      ...['_start', '_stop', '_pause', '_resume', '_deploy', '_undeploy', '_halt'].map(
        (action) => ({ method: 'POST', path: `/api/channels/${action}`, query: R }),
      ),
      { method: 'POST', path: '/api/channels/_startConnectors', query: R },
      { method: 'POST', path: '/api/channels/_stopConnectors', query: R },
      { method: 'POST', path: '/api/extensions/datapruner/_start' },
      { method: 'POST', path: '/api/extensions/datapruner/_stop' },
      // A generated control with a changed query, or an id that is not a UUID.
      { method: 'POST', path: `/api/channels/${CH}/_stop` },
      { method: 'POST', path: `/api/channels/${CH}/_stop`, query: { returnErrors: 'false' } },
      {
        method: 'POST',
        path: `/api/channels/${CH}/_deploy`,
        query: { returnErrors: 'true', debugOptions: 'x' },
      },
      { method: 'POST', path: '/api/channels/not-a-uuid/_stop', query: R },
      { method: 'GET', path: `/api/channels/${CH}/_stop`, query: R },
    ] as RequestSpec[]) {
      expect(
        () => open.check(request),
        `${request.method} ${request.path} ${JSON.stringify(request.query ?? {})}`,
      ).toThrow(RuntimeAllowListError);
    }
  });
});

describe('masking', () => {
  it('masks a literal after a secret-sounding name, and keeps the rest', () => {
    const { text, masked } = maskCode(
      'var password = "FAKE-PW-1";\nvar host = "partner.example.test";\nconn.setPassword(user, \'FAKE-PW-2\');',
    );
    expect(text).not.toContain('FAKE-PW-1');
    expect(text).not.toContain('FAKE-PW-2');
    expect(text).toContain('partner.example.test');
    expect(text).toContain(MASK);
    expect(masked).toBe(2);
  });

  it('masks credential-shaped text anywhere', () => {
    const samples = [
      'Authorization: Bearer FAKEBEARERTOKEN123456',
      'Basic RkFLRTpGQUtFLUJBU0lDLVBX',
      'https://fake-user:FAKE-URL-PW@host.example.test/path',
      'jdbc:postgresql://db/x;password=FAKE-JDBC-PW',
      'jdbc:oracle:thin:fakeuser/FAKE-ORA-PW@db.example.test:1521:XE',
      'token=FAKE-TOKEN-VALUE&x=1',
      // Built at run time so secret scanners do not flag these made-up samples.
      ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJmYWtlIn0', 'c2lnbmF0dXJlZmFrZQ'].join('.'),
      `${PEM_BEGIN}\nFAKE-PEM-BODY\n${PEM_END}`,
    ];
    for (const sampleText of samples) {
      const { text, masked } = maskText(sampleText);
      expect(masked, sampleText).toBeGreaterThan(0);
      expect(text).not.toMatch(
        /FAKE-(?:URL-PW|JDBC-PW|ORA-PW|TOKEN-VALUE|PEM-BODY)|FAKEBEARER|RkFLRT|eyJzdWIi/,
      );
    }
  });

  it('masks a long random-looking literal even without a name', () => {
    const { text } = maskCode("var x = 'Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MEFCQ0RFRg';");
    expect(text).not.toContain('Zm9vYmFy');
  });

  it('leaves ordinary code alone', () => {
    const code = "var name = msg['NAME'].toString();\nlogger.info('done');\nreturn 'ok';";
    expect(maskCode(code)).toEqual({ text: code, masked: 0 });
  });
});
