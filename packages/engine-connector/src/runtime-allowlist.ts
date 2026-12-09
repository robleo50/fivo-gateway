import type { AllowedCall, RequestSpec } from './allowlist';

/** The channel controls the gateway may send. `redeploy` is `deploy` on a deployed channel. */
export const CONTROL_ACTIONS = ['start', 'stop', 'pause', 'resume', 'deploy', 'undeploy'] as const;
export type ControlAction = (typeof CONTROL_ACTIONS)[number];

/** Thrown before any network activity when a request is not on the runtime allow-list. */
export class RuntimeAllowListError extends Error {
  constructor(method: string) {
    // The path is left out on purpose: it may carry anything the caller passed in.
    super(`refused: this ${method} request is not on the gateway allow-list`);
    this.name = 'RuntimeAllowListError';
  }
}

const CHANNEL = '/api/channels/{channelId}';
const BULK = { includeUndeployed: 'true' } as const;
const RETURN_ERRORS = { returnErrors: 'true' } as const;
const json = 'application/json' as const;

function entry(
  id: string,
  method: AllowedCall['method'],
  path: string,
  query: Readonly<Record<string, string>> = {},
  accept: AllowedCall['accept'] = json,
  body: AllowedCall['body'] = 'none',
): AllowedCall {
  return { id, method, path, query, accept, body };
}

const RUNTIME: readonly AllowedCall[] = [
  entry('login', 'POST', '/api/users/_login', {}, json, 'login-form'),
  entry('logout', 'POST', '/api/users/_logout'),
  entry('server-id', 'GET', '/api/server/id', {}, 'text/plain'),
  entry('server-version', 'GET', '/api/server/version', {}, 'text/plain'),
  entry('system-stats', 'GET', '/api/system/stats'),
  entry('channel-statuses', 'GET', '/api/channels/statuses', BULK),
  entry('channel-statistics', 'GET', '/api/channels/statistics', BULK),
  entry('channel-status', 'GET', `${CHANNEL}/status`),
  ...CONTROL_ACTIONS.map((action) =>
    entry(`${action}-channel`, 'POST', `${CHANNEL}/_${action}`, RETURN_ERRORS),
  ),
];

/** The calls the gateway may make to an engine, for reports and tests. */
export function runtimeCalls(): readonly AllowedCall[] {
  return RUNTIME;
}

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const PATTERNS = RUNTIME.map(
  (call) => new RegExp(`^${call.path.replace('{channelId}', UUID).replace(/\//g, '\\/')}$`, 'i'),
);

/**
 * The gate every gateway request passes before a connection is opened. Mirth 4.5.2 cannot
 * restrict an account, so this list is what keeps the gateway to the calls M1 proved: no
 * message content, no channel create, change or delete. A channel id must be a UUID; method,
 * path, query and body kind must match exactly.
 */
export class RuntimeAllowList {
  check(request: RequestSpec): AllowedCall {
    const query = request.query ?? {};
    const keys = Object.keys(query);
    const body = request.body?.kind ?? 'none';
    const index = RUNTIME.findIndex(
      (call, at) =>
        call.method === request.method &&
        PATTERNS[at]?.test(request.path) === true &&
        keys.length === Object.keys(call.query).length &&
        keys.every((key) => call.query[key] === query[key]) &&
        call.body === body,
    );
    const match = RUNTIME[index];
    if (match === undefined) throw new RuntimeAllowListError(request.method);
    return match;
  }
}
