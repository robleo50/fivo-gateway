import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { AllowList } from './allowlist';
import type { Phase, RequestSpec } from './allowlist';
import { MirthClient } from './client';
import type { MirthResponse } from './client';
import { normalizeFingerprint } from './pin';
import { PROBE_CHANNEL_NAME, PROBE_MESSAGES, probeChannelXml } from './probe-channel';
import { Recorder } from './recorder';

export interface ProbeOptions {
  phase: Phase;
  target: string;
  fingerprint: string;
  serverId: string;
  outDir: string;
  /** From MIRTH_TEST_USER and MIRTH_TEST_PASSWORD. Used for the login call and nothing else. */
  user: string;
  password: string;
  timeoutMs?: number;
  /** Wait between status reads while a channel changes state. */
  pollDelayMs?: number;
}

export interface ProbeResult {
  calls: readonly { name: string; method: string; path: string; status: number }[];
  notes: readonly string[];
}

/** Thrown when the engine is not the one named by --server-id. */
export class ServerIdMismatchError extends Error {
  constructor() {
    super('the engine answered with a different server id than --server-id; run stopped');
    this.name = 'ServerIdMismatchError';
  }
}

export class ProbeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProbeError';
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VERSION = /^\d{1,3}(\.\d{1,3}){1,3}$/;
/** com.mirth.connect.donkey.model.channel.DeployedState */
const STATES = [
  'DEPLOYING',
  'UNDEPLOYING',
  'STARTING',
  'STARTED',
  'PAUSING',
  'PAUSED',
  'STOPPING',
  'STOPPED',
  'SYNCING',
  'UNKNOWN',
] as const;
/** com.mirth.connect.donkey.model.message.Status */
const MESSAGE_STATUSES = [
  'RECEIVED',
  'FILTERED',
  'TRANSFORMED',
  'SENT',
  'QUEUED',
  'ERROR',
  'PENDING',
];
/** Content fields of a connector message; none should be filled when content is excluded. */
const CONTENT_FIELDS = ['raw', 'processedRaw', 'transformed', 'encoded', 'sent', 'response'];
const STATE_READS = 20;

type Json = unknown;

function field(value: Json, ...keys: string[]): Json {
  let current = value;
  for (const key of keys) {
    if (typeof current !== 'object' || current === null || Array.isArray(current)) return undefined;
    current = (current as Record<string, Json>)[key];
  }
  return current;
}

/** Mirth's JSON writes a one-item list as the bare item and an empty list as null. */
function asList(value: Json): Json[] {
  if (value === null || value === undefined) return [];
  return Array.isArray(value) ? value : [value];
}

function parseJson(response: MirthResponse): Json {
  try {
    return JSON.parse(response.body) as Json;
  } catch {
    return undefined;
  }
}

/** Returns the value only if it is on the fixed list, so free text never reaches the summary. */
function oneOf(value: Json, allowed: readonly string[]): string {
  return typeof value === 'string' && allowed.includes(value) ? value : '<not a known value>';
}

/**
 * Runs one phase of the probe. Always logs out, and in phase B always removes the probe
 * channel, also when a step fails.
 */
export async function runProbe(options: ProbeOptions): Promise<ProbeResult> {
  if (options.user === '' || options.password === '') {
    throw new ProbeError('MIRTH_TEST_USER and MIRTH_TEST_PASSWORD must both be set');
  }
  if (!UUID.test(options.serverId)) throw new ProbeError('--server-id must be a UUID');
  const fingerprint = normalizeFingerprint(options.fingerprint);
  const allowList = new AllowList(options.phase);
  const client = new MirthClient({
    target: options.target,
    fingerprint,
    allowList,
    ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
  });
  const recorder = new Recorder({
    outDir: options.outDir,
    phase: options.phase,
    target: options.target,
    fingerprint,
    serverId: options.serverId.toLowerCase(),
    secrets: [options.user, options.password, encodeURIComponent(options.password)],
  });
  const prefix = options.phase;
  let counter = 0;
  const nextName = (label: string): string =>
    `${prefix}${String(++counter).padStart(2, '0')}-${label}`;

  /** Sends, records, then checks the status: a refused call is still recorded. */
  const step = async (
    label: string,
    spec: RequestSpec,
    expected: readonly number[],
  ): Promise<MirthResponse> => {
    const name = nextName(label);
    const response = await client.request(spec);
    recorder.record(name, response);
    if (!expected.includes(response.status)) {
      throw new ProbeError(`${name}: unexpected HTTP ${response.status}`);
    }
    return response;
  };
  const get = (label: string, path: string, query?: Record<string, string>) =>
    step(label, { method: 'GET', path, ...(query === undefined ? {} : { query }) }, [200]);

  let failure: string | undefined;
  try {
    // Login. The response is recorded as a shape like any other call.
    const loginName = nextName('login');
    const login = await client.login(options.user, options.password);
    try {
      recorder.record(loginName, login);
      if (login.status !== 200 || !client.hasSession) {
        throw new ProbeError(`${loginName}: login refused (HTTP ${login.status})`);
      }
      const loginStatus = field(parseJson(login), 'com.mirth.connect.model.LoginStatus', 'status');
      recorder.note(
        `login status: ${oneOf(loginStatus, ['SUCCESS', 'SUCCESS_GRACE_PERIOD', 'FAIL', 'FAIL_LOCKED_OUT'])}`,
      );

      // The engine must be the one this run was approved for.
      const id = await get('server-id', '/api/server/id');
      if (id.body.trim().toLowerCase() !== options.serverId.toLowerCase()) {
        throw new ServerIdMismatchError();
      }
      if (options.phase === 'a') await phaseA(get, recorder);
      else await phaseB(step, get, allowList, recorder, options.pollDelayMs ?? 250);
    } finally {
      // Logout, also on failure. A failed logout must not hide the first error.
      if (client.hasSession) {
        try {
          recorder.record(nextName('logout'), await client.logout());
        } catch {
          recorder.note('logout failed; the session will end by its own timeout');
        }
      }
    }
  } catch (error) {
    failure = error instanceof Error ? error.message : 'unknown error';
    try {
      recorder.finish(failure);
    } catch {
      // Writing the summary must never replace the error that stopped the run.
    }
    throw error;
  }
  recorder.finish();
  return { calls: recorder.calls, notes: recorder.notes };
}

type Get = (label: string, path: string, query?: Record<string, string>) => Promise<MirthResponse>;
type Step = (
  label: string,
  spec: RequestSpec,
  expected: readonly number[],
) => Promise<MirthResponse>;

/** Phase A: GET only, whole engine. */
async function phaseA(get: Get, recorder: Recorder): Promise<void> {
  const version = (await get('server-version', '/api/server/version')).body.trim();
  recorder.note(`server version: ${VERSION.test(version) ? version : '<not a version number>'}`);
  await get('server-about', '/api/server/about');
  await get('system-info', '/api/system/info');
  await get('system-stats', '/api/system/stats');
  const statuses = await get('channel-statuses', '/api/channels/statuses', {
    includeUndeployed: 'true',
  });
  const statusList = asList(field(parseJson(statuses), 'list', 'dashboardStatus'));
  recorder.note(`channel statuses returned: ${statusList.length}`);
  const statistics = await get('channel-statistics', '/api/channels/statistics', {
    includeUndeployed: 'true',
  });
  const statisticsList = asList(field(parseJson(statistics), 'list', 'channelStatistics'));
  recorder.note(`channel statistics returned: ${statisticsList.length}`);
  recorder.note(
    'JSON lists: an empty list is written as null and a one-item list as the bare item, not an array',
  );
}

/** Reads GET /channels/idsAndNames into [id, name] pairs. Names stay in memory only. */
function idsAndNames(response: MirthResponse): [string, string][] {
  const pairs: [string, string][] = [];
  for (const entry of asList(field(parseJson(response), 'map', 'entry'))) {
    const pair = field(entry, 'string');
    if (Array.isArray(pair) && typeof pair[0] === 'string' && typeof pair[1] === 'string') {
      pairs.push([pair[0], pair[1]]);
    }
  }
  return pairs;
}

/** Phase B: one probe-owned channel, created here and deleted in the finally block. */
async function phaseB(
  step: Step,
  get: Get,
  allowList: AllowList,
  recorder: Recorder,
  pollDelayMs: number,
): Promise<void> {
  const channelId = randomUUID();
  const before = idsAndNames(await get('channel-ids-before', '/api/channels/idsAndNames'));
  if (before.some(([, name]) => name.trim().toLowerCase() === PROBE_CHANNEL_NAME)) {
    throw new ProbeError(
      'a channel with the probe channel name already exists; phase B will not start and has changed nothing',
    );
  }
  if (before.some(([id]) => id.toLowerCase() === channelId)) {
    throw new ProbeError('the generated channel id is already in use; run again');
  }
  allowList.bindProbeChannel(channelId);
  const channel = `/api/channels/${channelId}`;
  const control = (label: string, action: string) =>
    step(
      label,
      { method: 'POST', path: `${channel}/${action}`, query: { returnErrors: 'true' } },
      [200, 204],
    );

  /** Reads the channel status until it shows the wanted state. */
  const expectState = async (after: string, wanted: (typeof STATES)[number]): Promise<void> => {
    for (let read = 1; read <= STATE_READS; read++) {
      const status = await get(`status-after-${after}`, `${channel}/status`);
      const state = field(parseJson(status), 'dashboardStatus', 'state');
      if (state === wanted) {
        recorder.note(`state after ${after}: ${wanted} (status reads: ${read})`);
        return;
      }
      if (read === STATE_READS) {
        throw new ProbeError(
          `channel state after ${after} is ${oneOf(state, STATES)}, expected ${wanted}`,
        );
      }
      await sleep(pollDelayMs);
    }
  };

  let cleanupFailure: string | undefined;
  try {
    const created = await step(
      'create-channel',
      {
        method: 'POST',
        path: '/api/channels',
        body: { kind: 'channel-xml', text: probeChannelXml(channelId) },
      },
      [200, 201],
    );
    if (field(parseJson(created), 'boolean') !== true) {
      throw new ProbeError('create-channel: the engine did not confirm the channel was created');
    }
    recorder.note(
      'create-channel: body sent as XML (Mirth export format); answers {"boolean":true}',
    );

    await control('deploy', '_deploy');
    await expectState('deploy', 'STARTED');
    await control('pause', '_pause');
    await expectState('pause', 'PAUSED');
    await control('resume', '_resume');
    await expectState('resume', 'STARTED');
    await control('stop', '_stop');
    await expectState('stop', 'STOPPED');
    await control('start', '_start');
    await expectState('start', 'STARTED');
    await control('redeploy', '_deploy');
    await expectState('redeploy', 'STARTED');

    // Message 1 goes without destinationMetaDataId, 2 and 3 name destination 1, to record
    // what the engine does in each case.
    for (const [index, text] of PROBE_MESSAGES.entries()) {
      await step(
        `send-message-${index + 1}`,
        {
          method: 'POST',
          path: `${channel}/messages`,
          ...(index === 0 ? {} : { query: { destinationMetaDataId: '1' } }),
          body: { kind: 'message-text', text },
        },
        [200, 201, 204],
      );
    }

    const search = await get('message-search', `${channel}/messages`, {
      includeContent: 'false',
      offset: '0',
      limit: '20',
    });
    noteSearch(search, recorder);
  } finally {
    // Undeploy and delete, whatever happened above. Each step is tried on its own.
    try {
      await control('undeploy', '_undeploy');
      const gone = await step(
        'status-after-undeploy',
        { method: 'GET', path: `${channel}/status` },
        [200, 404],
      );
      recorder.note(`status after undeploy: HTTP ${gone.status}`);
    } catch {
      recorder.note('undeploy step failed during cleanup; delete was still attempted');
    }
    try {
      await step('delete-channel', { method: 'DELETE', path: channel }, [200, 204]);
      const after = idsAndNames(await get('channel-ids-after', '/api/channels/idsAndNames'));
      if (after.some(([id]) => id.toLowerCase() === channelId)) {
        cleanupFailure = `the probe channel ${channelId} is still listed after delete`;
      } else {
        recorder.note('probe channel removed: its id is no longer listed');
      }
    } catch {
      cleanupFailure = `could not delete the probe channel ${channelId}; remove it by hand`;
    }
    if (cleanupFailure !== undefined) recorder.note(`CLEANUP FAILED: ${cleanupFailure}`);
  }
  if (cleanupFailure !== undefined) throw new ProbeError(cleanupFailure);
}

/** Notes what the message search answer carries. Counts and booleans only. */
function noteSearch(search: MirthResponse, recorder: Recorder): void {
  const messages = asList(field(parseJson(search), 'list', 'message'));
  recorder.note(`message search (content excluded): ${messages.length} messages returned`);
  let withStatus = 0;
  let metaDataMapKey = 0;
  let metaDataMapFilled = 0;
  let contentFilled = 0;
  let connectorMessages = 0;
  const perMessage: number[] = [];
  const statuses = new Set<string>();
  for (const message of messages) {
    const entries = asList(field(message, 'connectorMessages', 'entry'));
    perMessage.push(entries.length);
    for (const entry of entries) {
      const connectorMessage = field(entry, 'connectorMessage');
      if (typeof connectorMessage !== 'object' || connectorMessage === null) continue;
      connectorMessages++;
      const record = connectorMessage as Record<string, Json>;
      if (typeof record.status === 'string') {
        withStatus++;
        statuses.add(oneOf(record.status, MESSAGE_STATUSES));
      }
      if ('metaDataMap' in record) metaDataMapKey++;
      if (record.metaDataMap !== null && record.metaDataMap !== undefined) metaDataMapFilled++;
      if (CONTENT_FIELDS.some((name) => field(record[name], 'content') !== undefined)) {
        contentFilled++;
      }
    }
  }
  recorder.note(
    `connector messages per message, newest first: ${perMessage.join(', ') || 'none'} (message 1 was sent without destinationMetaDataId, messages 2 and 3 with destinationMetaDataId=1)`,
  );
  recorder.note(
    `connector statuses present: ${withStatus > 0 ? 'yes' : 'no'} (${withStatus} of ${connectorMessages} connector messages; values seen: ${[...statuses].sort().join(', ') || 'none'})`,
  );
  recorder.note(
    `metadata map present: field in ${metaDataMapKey} of ${connectorMessages} connector messages, filled (not null) in ${metaDataMapFilled}`,
  );
  recorder.note(
    `message content present although excluded: ${contentFilled > 0 ? `YES, in ${contentFilled} connector messages` : 'no'}`,
  );
}
