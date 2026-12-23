import { afterEach, describe, expect, it } from 'vitest';
import {
  AllowList,
  EngineSession,
  RuntimeAllowList,
  RuntimeAllowListError,
  channelDestinations,
  countMessages,
  importXmlProblem,
  messageWriteCalls,
  removeAll,
  removeFiltered,
  removeOne,
  reprocessFiltered,
  reprocessOne,
  sendMessage,
} from '../src/index';
import type { RequestSpec } from '../src/index';
import { FakeEngine } from './helpers/fake-engine';

// M20 U7b: the engine calls of the message writes. The fixed endpoints (Mirth 4.5.2
// MessageServletInterface.java), what the allow-list lets through and what it never does, and
// the bytes of a sent message. All made up.

const CH = '11111111-2222-4333-8444-555555555555';
const on = new RuntimeAllowList({ sensitiveReads: () => ['message_content'] });
const off = new RuntimeAllowList();
const base = `/api/channels/${CH}/messages`;
const post = (path: string, rest: Partial<RequestSpec> = {}): RequestSpec => ({
  method: 'POST',
  path,
  ...rest,
});
const del = (path: string, rest: Partial<RequestSpec> = {}): RequestSpec => ({
  method: 'DELETE',
  path,
  ...rest,
});
const both = { replace: 'false', filterDestinations: 'false' };
const text = { kind: 'message-text-utf8' as const, text: 'made-up' };

describe('message write allow-list', () => {
  it('names seven fixed calls and no other', () => {
    expect(messageWriteCalls().map((call) => `${call.method} ${call.path}`)).toEqual([
      'POST /api/channels/{channelId}/messages/{messageId}/_reprocess',
      'POST /api/channels/{channelId}/messages/_reprocess',
      'DELETE /api/channels/{channelId}/messages/{messageId}',
      'DELETE /api/channels/{channelId}/messages',
      'DELETE /api/channels/{channelId}/messages/_removeAll',
      'POST /api/channels/{channelId}/messages',
      'POST /api/channels/{channelId}/messages/_import',
    ]);
  });

  it('M20 U7c: the import is one fixed call with an XML body; never a path, never a query', () => {
    const xml = { kind: 'message-xml' as const, text: '<message></message>' };
    expect(on.check(post(`${base}/_import`, { body: xml })).id).toBe('messages-import');
    for (const request of [
      post(`${base}/_import`, { body: xml, query: { overwrite: 'true' } }),
      post(`${base}/_import`),
      post(`${base}/_import`, { body: text }),
      post(`${base}/_importFromPath`, { body: xml }),
      post(`${base}/_importFromPath`, { body: xml, query: { includeSubfolders: 'true' } }),
      post(`/api/channels/_import`, { body: xml }),
    ]) {
      expect(() => on.check(request), JSON.stringify(request).slice(0, 80)).toThrow();
    }
    // Only where message content is on.
    expect(() => off.check(post(`${base}/_import`, { body: xml }))).toThrow(RuntimeAllowListError);
  });

  it.each<[string, string, string | null]>([
    ['one message', '<message><messageId>4</messageId></message>', null],
    [
      'predefined entities and a carriage return reference',
      '<message><raw>a &amp; b&#xd;</raw></message>',
      null,
    ],
    ['a DOCTYPE', '<!DOCTYPE message><message></message>', 'import_doctype'],
    [
      'an entity declaration',
      '<message><!ENTITY x SYSTEM "file:///made-up"></message>',
      'import_doctype',
    ],
    ['an entity that is not declared', '<message>&made;</message>', 'import_not_xml'],
    ['a root that is not message', '<list></list>', 'import_wrong_root'],
    ['an element that is not closed', '<message><raw></message>', 'import_not_xml'],
    ['text after the root', '<message></message>more', 'import_not_xml'],
    ['a processing instruction', '<message><?made up?></message>', 'import_not_carried'],
    ['a lone surrogate', '<message>\ud800</message>', 'import_not_carried'],
    ['a name with a colon', '<message><a:b></a:b></message>', 'import_not_xml'],
  ])('M20 U7c: the XML check: %s', (_name, xml, problem) => {
    expect(importXmlProblem(xml)).toBe(problem);
  });

  it.each<[string, RequestSpec, string]>([
    ['reprocess one', post(`${base}/7/_reprocess`, { query: both }), 'messages-reprocess-one'],
    [
      'reprocess one through two destinations, overwriting',
      post(`${base}/7/_reprocess`, {
        query: { replace: 'true', filterDestinations: 'true' },
        queryList: { metaDataId: ['1', '3'] },
      }),
      'messages-reprocess-one',
    ],
    [
      'reprocess a filtered result',
      post(`${base}/_reprocess`, { query: { ...both, status: 'ERROR', minMessageId: '5' } }),
      'messages-reprocess-filtered',
    ],
    ['remove one', del(`${base}/7`), 'messages-remove-one'],
    [
      'remove a filtered result',
      del(base, { query: { startDate: '2026-12-01T00:00:00.000+0000', includedMetaDataId: '0' } }),
      'messages-remove-filtered',
    ],
    [
      'remove all',
      del(`${base}/_removeAll`, {
        query: { restartRunningChannels: 'false', clearStatistics: 'true' },
      }),
      'messages-remove-all',
    ],
    ['send', post(base, { body: text }), 'messages-send'],
    [
      'send to one destination',
      post(base, { body: text, queryList: { destinationMetaDataId: ['2'] } }),
      'messages-send',
    ],
  ])('lets %s through where content is on', (_name, request, id) => {
    expect(on.check(request).id).toBe(id);
    // The same request where the engine's content switch is off: refused before the network.
    expect(() => off.check(request)).toThrow(RuntimeAllowListError);
  });

  it.each<[string, RequestSpec]>([
    [
      'reprocess one with a text search',
      post(`${base}/7/_reprocess`, { query: { ...both, textSearch: 'x' } }),
    ],
    [
      'reprocess one without filterDestinations',
      post(`${base}/7/_reprocess`, { query: { replace: 'true' } }),
    ],
    [
      'filterDestinations without a destination',
      post(`${base}/7/_reprocess`, { query: { replace: 'false', filterDestinations: 'true' } }),
    ],
    [
      'destinations without filterDestinations',
      post(`${base}/7/_reprocess`, { query: both, queryList: { metaDataId: ['1'] } }),
    ],
    [
      'the source connector as a destination',
      post(`${base}/7/_reprocess`, {
        query: { replace: 'false', filterDestinations: 'true' },
        queryList: { metaDataId: ['0'] },
      }),
    ],
    [
      'a destination twice',
      post(base, { body: text, queryList: { destinationMetaDataId: ['2', '2'] } }),
    ],
    ['_reprocessWithFilter', post(`${base}/_reprocessWithFilter`, { query: both })],
    [
      'a filtered reprocess with a content search',
      post(`${base}/_reprocess`, { query: { ...both, rawContentSearch: 'x' } }),
    ],
    ['remove one destination of a message', del(`${base}/7`, { query: { metaDataId: '1' } })],
    ['remove by patient id', del(`${base}/7`, { query: { patientId: 'made-up' } })],
    ['a filtered remove with a text search', del(base, { query: { textSearch: 'x' } })],
    ['_remove with a filter body', post(`${base}/_remove`)],
    ['remove all without its two options', del(`${base}/_removeAll`)],
    ['a filtered remove with no filter at all', del(base)],
    ['a filtered reprocess with no filter at all', post(`${base}/_reprocess`, { query: both })],
    [
      'remove all messages of many channels',
      del('/api/channels/_removeAllMessages', { query: { channelId: CH } }),
    ],
    ['_removeAllMessagesPost', post('/api/channels/_removeAllMessagesPost')],
    ['send with overwrite', post(base, { body: text, query: { overwrite: 'true' } })],
    [
      'send with an original message id',
      post(base, { body: text, query: { originalMessageId: '7' } }),
    ],
    ['send with a source map entry', post(base, { body: text, query: { sourceMapEntry: 'a=b' } })],
    ['send marked imported', post(base, { body: text, query: { imported: 'true' } })],
    [
      'send without the charset body kind',
      post(base, { body: { kind: 'message-text', text: 'x' } }),
    ],
    [
      'import with another kind of body',
      post(`${base}/_import`, { body: { kind: 'channel-xml', text: '<message/>' } }),
    ],
    ['import from a path', post(`${base}/_importFromPath`, { body: text })],
    ['export', post(`${base}/_export`)],
    ['a channel delete', del(`/api/channels/${CH}`)],
    ['a channel id that is not a UUID', del('/api/channels/..%2Fusers/messages/7')],
    [
      'a repeated key on another call',
      { method: 'GET', path: `/api/channels/${CH}/status`, queryList: { x: ['1'] } },
    ],
  ])('refuses %s before the network', (_name, request) => {
    expect(() => on.check(request)).toThrow(RuntimeAllowListError);
  });

  it('the probe allow-lists refuse a repeated query key', () => {
    for (const phase of ['a', 'b'] as const) {
      expect(() =>
        new AllowList(phase).check({
          method: 'GET',
          path: '/api/server/version',
          queryList: { x: ['1'] },
        }),
      ).toThrow();
    }
  });
});

describe('message writes against an engine', () => {
  let engine: FakeEngine;
  afterEach(async () => {
    await (engine as FakeEngine | undefined)?.close();
  });
  const session = (content = true) =>
    new EngineSession({
      baseUrl: engine.url,
      fingerprint: engine.fingerprint,
      serverId: engine.serverId,
      credentials: () => Promise.resolve({ username: engine.user, password: engine.password }),
      ...(content ? { sensitiveReads: () => ['message_content'] } : {}),
    });

  it('a sent text arrives byte for byte: ñ, é, an en dash and a bare carriage return', async () => {
    engine = await FakeEngine.start({ [CH]: 'Made-up channel' });
    const sent = 'MSH|^~\\&|MADE-UP\rPID|1||ñandú café – x\rOBX|1|TX|||línea\r';
    expect(await sendMessage(session(), CH, sent, [2, 1])).toBe(77);
    const [call] = engine.messageWrites;
    expect(call).toMatchObject({
      method: 'POST',
      path: `/api/channels/${CH}/messages`,
      query: '?destinationMetaDataId=2&destinationMetaDataId=1',
      contentType: 'text/plain; charset=UTF-8',
    });
    // The bytes on the wire are exactly the UTF-8 of the text: nothing added, nothing changed.
    expect(call?.bodyHex).toBe(Buffer.from(sent, 'utf8').toString('hex'));
    expect(call?.bodyHex).toContain('c3b1'); // ñ
    expect(call?.bodyHex).toContain('c3a9'); // é
    expect(call?.bodyHex).toContain('e28093'); // –
    expect(call?.bodyHex).not.toContain('0a'); // no line feed was put beside a carriage return
    expect(call?.bodyHex.match(/0d/g)).toHaveLength(3);
    // A JVM that reads by the named charset gets the text back; one that ignored it would not.
    const bytes = Buffer.from(call?.bodyHex ?? '', 'hex');
    expect(new TextDecoder('utf-8', { fatal: true }).decode(bytes)).toBe(sent);
    expect(new TextDecoder('windows-1252').decode(bytes)).not.toBe(sent);
  });

  it('each write is one call to its fixed endpoint', async () => {
    engine = await FakeEngine.start({ [CH]: 'Made-up channel' });
    engine.messageCount = 12;
    const s = session();
    const filter = { status: 'ERROR', received_from: '2026-12-01T00:00:00Z', max_message_id: 90 };
    expect(await countMessages(s, CH, filter)).toBe(12);
    await reprocessOne(s, CH, 7, false);
    await reprocessOne(s, CH, 7, true, [1]);
    await reprocessFiltered(s, CH, filter, false);
    await removeOne(s, CH, 7);
    await removeFiltered(s, CH, filter);
    await removeAll(s, CH, false, true);
    const q = 'status=ERROR&startDate=2026-12-01T00%3A00%3A00.000%2B0000&maxMessageId=90';
    expect(engine.messageWrites.map((c) => `${c.method} ${c.path}${c.query}`)).toEqual([
      `GET ${base}/count?${q}`,
      `POST ${base}/7/_reprocess?replace=false&filterDestinations=false`,
      `POST ${base}/7/_reprocess?replace=true&filterDestinations=true&metaDataId=1`,
      `POST ${base}/_reprocess?${q}&replace=false&filterDestinations=false`,
      `DELETE ${base}/7`,
      `DELETE ${base}?${q}`,
      `DELETE ${base}/_removeAll?restartRunningChannels=false&clearStatistics=true`,
    ]);
    // No write has a body or a content type.
    expect(engine.messageWrites.every((c) => c.body === '' && c.contentType === '')).toBe(true);
  });

  it('nothing is sent where content is off, and an engine error names a status only', async () => {
    engine = await FakeEngine.start({ [CH]: 'Made-up channel' });
    await expect(removeOne(session(false), CH, 7)).rejects.toThrow(RuntimeAllowListError);
    expect(engine.messageWrites).toHaveLength(0);
    engine.messageWriteStatus = 500;
    await expect(removeOne(session(), CH, 7)).rejects.toMatchObject({ code: 'unexpected_status' });
  });

  it('reads the destinations of a deployed channel, none of an undeployed one', async () => {
    engine = await FakeEngine.start({ [CH]: 'Made-up channel' });
    expect(
      await channelDestinations(session(), '99999999-2222-4333-8444-555555555555'),
    ).toBeUndefined();
    expect(await channelDestinations(session(), CH)).toEqual([]);
    engine.destinations = [
      { metaDataId: 2, name: 'Made-up file writer' },
      { metaDataId: 1, name: 'Made-up sender' },
    ];
    expect(await channelDestinations(session(), CH)).toEqual([
      { meta_data_id: 1, name: 'Made-up sender' },
      { meta_data_id: 2, name: 'Made-up file writer' },
    ]);
  });
});
