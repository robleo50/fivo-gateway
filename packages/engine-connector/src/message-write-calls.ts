// M20 U7b: the engine calls of the message writes (`messages.*`), each a fixed endpoint of
// Mirth Connect 4.5.2's MessageServletInterface.java (tag 4.5.2, read 22 Dec 2026; the line
// numbers are that file's). No path and no query key comes from the caller: the allow-list
// below names every one, and a call that does not match is refused before any network
// activity.
//
//   reprocess one       POST   /channels/{id}/messages/{messageId}/_reprocess   (l. 374-383)
//                       replace, filterDestinations, metaDataId (repeated)
//   reprocess filtered  POST   /channels/{id}/messages/_reprocess               (l. 326-371)
//                       the filter's query keys, replace, filterDestinations, metaDataId
//   remove one          DELETE /channels/{id}/messages/{messageId}              (l. 444-452)
//                       no query: never metaDataId, never patientId
//   remove filtered     DELETE /channels/{id}/messages                          (l. 399-442)
//                       the filter's query keys
//   remove all          DELETE /channels/{id}/messages/_removeAll               (l. 455-462)
//                       restartRunningChannels, clearStatistics
//   send                POST   /channels/{id}/messages                          (l. 62-79)
//                       destinationMetaDataId (repeated; none named: through no destination,
//                       seen on 4.5.2 and OIE 4.7.0); body text/plain, the raw message.
//                       Answer: the new message id as `{"long": n}` with 201 (recorded on
//                       Mirth 4.5.2: test/fixtures/mirth-4.5.2/phase-b/b17-send-message-1.json).
//
//   import (M20 U7c)    POST   /channels/{id}/messages/_import                  (l. 228-236)
//                       no query; body application/xml, one `<message>` as an engine
//                       exported it. Answer: 204, no body. The engine reads an XML body as
//                       UTF-8 whatever its default charset is (XmlMessageBodyReader.java).
//
// `overwrite`, `imported`, `originalMessageId` and `sourceMapEntry` of the send have no rule,
// so none can be sent. Not on the list at all: `_reprocessWithFilter`, `_remove` (filter
// bodies), `_removeAllMessages` (many channels), `_importFromPath` (it would make the engine's
// host read a file a browser user names), every export.
//
// The text of a send goes as `text/plain; charset=UTF-8`, its bytes exactly the UTF-8 of the
// text: the charset is named so that a JVM whose default charset is windows-1252 cannot read
// it as anything else. Nothing here logs, keeps or returns the text.
import type { AllowedCall, RequestSpec } from './allowlist';

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const MESSAGE_ID = '[1-9][0-9]{0,15}';
const BOOL = /^(?:true|false)$/;
const LONG = /^[1-9][0-9]{0,15}$/;
const META = /^(?:0|[1-9][0-9]{0,9})$/;
const DESTINATION = /^[1-9][0-9]{0,9}$/;
const MIRTH_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+0000$/;
const STATUS = /^(?:RECEIVED|FILTERED|TRANSFORMED|SENT|QUEUED|ERROR|PENDING)$/;

type Rule = { pattern: RegExp; required: boolean };
const opt = (pattern: RegExp): Rule => ({ pattern, required: false });
const req = (pattern: RegExp): Rule => ({ pattern, required: true });

const FILTER: Readonly<Record<string, Rule>> = {
  status: opt(STATUS),
  includedMetaDataId: opt(META),
  startDate: opt(MIRTH_TIME),
  endDate: opt(MIRTH_TIME),
  minMessageId: opt(LONG),
  maxMessageId: opt(LONG),
};
const REPROCESS: Readonly<Record<string, Rule>> = {
  replace: req(BOOL),
  filterDestinations: req(BOOL),
};

interface WriteCall {
  call: AllowedCall;
  pattern: RegExp;
  query: Readonly<Record<string, Rule>>;
  /** The one repeated query key the call may carry, each value a destination's metaDataId. */
  list?: string;
  /** True for the two calls over a filter: at least one filter key is required. */
  filtered?: true;
}

const CH = '/api/channels/{channelId}';
function write(
  id: string,
  method: 'POST' | 'DELETE',
  path: string,
  query: Readonly<Record<string, Rule>>,
  list?: string,
  body: AllowedCall['body'] = 'none',
): WriteCall {
  const source = path
    .replace(/[.*+?^$()|[\]\\]/g, '\\$&')
    .replace('{channelId}', UUID)
    .replace('{messageId}', MESSAGE_ID);
  return {
    call: { id, method, path, query: {}, accept: 'application/json', body },
    pattern: new RegExp(`^${source}$`, 'i'),
    query,
    ...(list === undefined ? {} : { list }),
  };
}

const CALLS: readonly WriteCall[] = [
  write(
    'messages-reprocess-one',
    'POST',
    `${CH}/messages/{messageId}/_reprocess`,
    REPROCESS,
    'metaDataId',
  ),
  {
    ...write(
      'messages-reprocess-filtered',
      'POST',
      `${CH}/messages/_reprocess`,
      { ...FILTER, ...REPROCESS },
      'metaDataId',
    ),
    filtered: true,
  },
  write('messages-remove-one', 'DELETE', `${CH}/messages/{messageId}`, {}),
  { ...write('messages-remove-filtered', 'DELETE', `${CH}/messages`, FILTER), filtered: true },
  write('messages-remove-all', 'DELETE', `${CH}/messages/_removeAll`, {
    restartRunningChannels: req(BOOL),
    clearStatistics: req(BOOL),
  }),
  write(
    'messages-send',
    'POST',
    `${CH}/messages`,
    {},
    'destinationMetaDataId',
    'message-text-utf8',
  ),
  write('messages-import', 'POST', `${CH}/messages/_import`, {}, undefined, 'message-xml'),
];

/** The message write calls, for reports and tests. */
export function messageWriteCalls(): readonly AllowedCall[] {
  return CALLS.map((entry) => entry.call);
}

/**
 * The matching message write call, or undefined. Never touches the network. Matches only
 * when the engine's config turns message content on (`enabled` lists `message_content`): the
 * same switch as the content reads.
 */
export function matchMessageWriteCall(
  request: RequestSpec,
  enabled: readonly string[] = [],
): AllowedCall | undefined {
  if (!enabled.includes('message_content')) return undefined;
  const query = request.query ?? {};
  const lists = request.queryList ?? {};
  const body = request.body?.kind ?? 'none';
  const found = CALLS.find((entry) => {
    if (entry.call.method !== request.method || !entry.pattern.test(request.path)) return false;
    if (entry.call.body !== body) return false;
    for (const [key, value] of Object.entries(query)) {
      const rule = entry.query[key];
      if (rule === undefined || typeof value !== 'string' || !rule.pattern.test(value)) {
        return false;
      }
    }
    if (!Object.entries(entry.query).every(([key, rule]) => key in query || !rule.required)) {
      return false;
    }
    const listKeys = Object.keys(lists);
    if (listKeys.length > 1 || (listKeys.length === 1 && listKeys[0] !== entry.list)) return false;
    const values = entry.list === undefined ? [] : (lists[entry.list] ?? []);
    if (listKeys.length === 1 && values.length === 0) return false;
    // A send names every destination of the channel; 200 of them still fit in a request line.
    if (values.length > 200 || new Set(values).size !== values.length) return false;
    if (!values.every((value) => typeof value === 'string' && DESTINATION.test(value))) {
      return false;
    }
    // A filtered write names at least one filter key: the bare call, which would take every
    // message of the channel, is never sent (remove all is its own call, with its own options).
    if (entry.filtered === true && !Object.keys(FILTER).some((key) => key in query)) return false;
    // Destinations are named exactly when the reprocess says it filters them.
    if ('filterDestinations' in entry.query) {
      if ((query.filterDestinations === 'true') !== values.length > 0) return false;
    }
    return true;
  });
  return found?.call;
}
