import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { makeSelfSignedCertificate } from './self-signed';

/**
 * A fake Mirth 4.5.2 for the session pool and the gateway: answers the runtime allow-list
 * only, in the shapes the probe recorded (bare one-item lists, null empty lists, 404 for an
 * undeployed channel's status, 204 for controls). All data in it is made up.
 */
export interface FakeChannel {
  name: string;
  /** undefined while the channel is not deployed. */
  state: string | undefined;
  received: number;
}

const NEXT: Record<string, string | undefined> = {
  _deploy: 'STARTED',
  _start: 'STARTED',
  _resume: 'STARTED',
  _pause: 'PAUSED',
  _stop: 'STOPPED',
  _undeploy: undefined,
};

function collapse<T>(key: string, items: T[]): Record<string, T | T[]> | null {
  if (items.length === 0) return null;
  return { [key]: items.length === 1 ? (items[0] as T) : items };
}

export class FakeEngine {
  readonly channels = new Map<string, FakeChannel>();
  readonly certificate = makeSelfSignedCertificate('fake-engine');
  readonly requests: { method: string; path: string }[] = [];
  serverId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  user = 'made-up-user';
  password = 'made-up-pass phrase&=1';
  logins = 0;
  loginAttempts = 0;
  /** Status reads that still show the old state after a control. */
  settleReads = 0;
  /** Hold each login this long, to prove logins are not sent in parallel. */
  loginDelayMs = 0;
  #session = 0;
  #pending = new Map<string, { reads: number; state: string | undefined }>();
  readonly #server: https.Server;

  private constructor() {
    this.#server = https.createServer(
      { key: this.certificate.key, cert: this.certificate.cert },
      (request, response) => {
        const chunks: Buffer[] = [];
        request.on('data', (chunk: Buffer) => chunks.push(chunk));
        request.on('end', () => this.#handle(request, Buffer.concat(chunks).toString(), response));
      },
    );
  }

  static async start(channels: Record<string, string> = {}): Promise<FakeEngine> {
    const fake = new FakeEngine();
    for (const [id, name] of Object.entries(channels)) {
      fake.channels.set(id, { name, state: 'STARTED', received: 0 });
    }
    await new Promise<void>((resolve) => fake.#server.listen(0, '127.0.0.1', resolve));
    return fake;
  }

  get url(): string {
    return `https://127.0.0.1:${(this.#server.address() as AddressInfo).port}`;
  }

  get fingerprint(): string {
    return this.certificate.fingerprint;
  }

  /** The engine forgets its sessions: the next call with the old cookie answers 401. */
  expireSessions(): void {
    this.#session++;
  }

  count(path: string): number {
    return this.requests.filter((request) => request.path.endsWith(path)).length;
  }

  async close(): Promise<void> {
    this.#server.closeAllConnections();
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }

  #status(id: string, channel: FakeChannel): Record<string, unknown> {
    const stats = {
      entry: [
        { 'com.mirth.connect.donkey.model.message.Status': 'RECEIVED', long: channel.received },
      ],
    };
    const base = {
      channelId: id,
      state: channel.state ?? 'STOPPED',
      statistics: stats,
      lifetimeStatistics: stats,
      queueEnabled: false,
      queued: 0,
      waitForPrevious: false,
    };
    return {
      ...base,
      name: channel.name,
      statusType: 'CHANNEL',
      deployedRevisionDelta: 0,
      deployedDate: { time: 1234567890123, timezone: 'Made/Up' },
      childStatuses: {
        dashboardStatus: { ...base, name: 'Source', statusType: 'SOURCE_CONNECTOR', metaDataId: 0 },
      },
    };
  }

  #handle(request: IncomingMessage, body: string, response: ServerResponse): void {
    const url = new URL(request.url ?? '/', 'https://fake');
    const method = request.method ?? '';
    const path = url.pathname;
    this.requests.push({ method, path });
    const json = (status: number, value: unknown): void => {
      response.writeHead(status, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify(value));
    };
    const text = (value: string): void => {
      response.writeHead(200, { 'Content-Type': 'text/plain' });
      response.end(value);
    };
    if (request.headers['x-requested-with'] === undefined) return json(400, { message: 'header' });
    const cookie = `JSESSIONID=fake-${this.#session}`;
    if (method === 'POST' && path === '/api/users/_login') {
      this.loginAttempts++;
      const form = new URLSearchParams(body);
      const ok = form.get('username') === this.user && form.get('password') === this.password;
      setTimeout(() => {
        if (ok) {
          this.logins++;
          response.setHeader('Set-Cookie', [`${cookie}; Path=/api; Secure`]);
        }
        json(ok ? 200 : 401, {
          'com.mirth.connect.model.LoginStatus': { status: ok ? 'SUCCESS' : 'FAIL' },
        });
      }, this.loginDelayMs);
      return;
    }
    if (!(request.headers.cookie ?? '').includes(cookie)) return json(401, { status: '401' });
    if (method === 'POST' && path === '/api/users/_logout') {
      this.#session++;
      response.writeHead(204).end();
      return;
    }
    if (method === 'GET' && path === '/api/server/id') return text(this.serverId);
    if (method === 'GET' && path === '/api/server/version') return text('4.5.2');
    if (method === 'GET' && path === '/api/system/stats') {
      const stats = {
        timestamp: { time: 1, timezone: 'Made/Up' },
        cpuUsagePct: 0.25,
        allocatedMemoryBytes: 2,
        freeMemoryBytes: 1,
        maxMemoryBytes: 4,
        diskFreeBytes: 8,
        diskTotalBytes: 16,
      };
      return json(200, { 'com.mirth.connect.model.SystemStats': stats });
    }
    if (method === 'GET' && path === '/api/channels/statuses') {
      // As Mirth does: the dashboard lists deployed channels only.
      const list = [...this.channels]
        .filter(([, channel]) => channel.state !== undefined)
        .map(([id, channel]) => this.#status(id, channel));
      return json(200, { list: collapse('dashboardStatus', list) });
    }
    if (method === 'GET' && path === '/api/channels/statistics') {
      const list = [...this.channels].map(([id, channel]) => ({
        serverId: this.serverId,
        channelId: id,
        received: channel.received,
        sent: 0,
        error: 0,
        filtered: 0,
        queued: 0,
      }));
      return json(200, { list: collapse('channelStatistics', list) });
    }
    const match = /^\/api\/channels\/([^/]+)\/(status|_[a-z]+)$/.exec(path);
    const id = match?.[1] ?? '';
    const channel = this.channels.get(id);
    if (match === null || channel === undefined) return json(404, { status: '404' });
    if (method === 'GET' && match[2] === 'status') {
      const pending = this.#pending.get(id);
      if (pending !== undefined && --pending.reads < 0) {
        channel.state = pending.state;
        this.#pending.delete(id);
      }
      if (channel.state === undefined) return json(404, { status: '404' });
      return json(200, { dashboardStatus: this.#status(id, channel) });
    }
    const action = match[2] ?? '';
    if (method === 'POST' && action in NEXT) {
      if (this.settleReads > 0)
        this.#pending.set(id, { reads: this.settleReads, state: NEXT[action] });
      else channel.state = NEXT[action];
      response.writeHead(204).end();
      return;
    }
    json(404, { status: '404' });
  }
}
