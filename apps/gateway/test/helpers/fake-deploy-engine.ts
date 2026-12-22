/**
 * A fake Mirth 4.5.2 for the deployment tracker (M17 F1). An HTTPS server, so the real
 * session, the real certificate pin and the real allow-list are on the path of every call.
 *
 * It keeps a saved revision and a deployed revision per channel, as the engine does, and
 * works out `deployedRevisionDelta` at the moment of each status call: saved minus deployed.
 * A save raises the revision by one. A channel that is removed and made again under the same
 * id starts at 1 again. A restart deploys every deployed channel again with a new time.
 * `onRequest` runs before each answer, so a test can save, redeploy, undeploy, remove or
 * remake a channel between any two calls.
 *
 * All data is made up. `MARKER` is planted in every definition (its six scripts): no part of
 * it may reach a frame, a log line or a state file.
 */
import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { makeSelfSignedCertificate } from '../../../../packages/engine-connector/test/helpers/self-signed';
import { definitionXmlOf } from '../../../../packages/engine-connector/test/helpers/definition-xml';

export const MARKER = 'FAKE-m17f1-definition-marker';

export interface DeployChannel {
  name: string;
  /** The saved revision. */
  revision: number;
  lastModified: number;
  /** Undefined while the channel is not deployed. */
  deployed: { at: number; revision: number; templatesChanged: boolean } | undefined;
}

export const deployChannelId = (n: number): string =>
  `${n.toString(16).padStart(8, '0')}-2222-4333-8444-555555555555`;

function collapse<T>(key: string, items: T[]): Record<string, T | T[]> | null {
  if (items.length === 0) return null;
  return { [key]: items.length === 1 ? (items[0] as T) : items };
}

const calendar = (time: number) => ({ time, timezone: 'America/New_York' });

export class FakeDeployEngine {
  readonly channels = new Map<string, DeployChannel>();
  readonly certificate = makeSelfSignedCertificate('fake-deploy-engine');
  /** Every request after the login, in order. */
  readonly requests: { method: string; path: string }[] = [];
  /** Every deployment the engine ever made: the truth a reported revision is checked against. */
  readonly deploys: { id: string; at: number; revision: number }[] = [];
  /** Paths that answer 500. */
  readonly failing = new Set<string>();
  /** Runs before each answer (after the request is counted). */
  onRequest: ((method: string, path: string, n: number) => void) | undefined;
  /** Holds each answer this long. */
  delayMs = 0;
  /** A function that holds answers of matching paths until it resolves. */
  gate: ((path: string) => Promise<void> | undefined) | undefined;
  /** An engine in a state this fake has no model of: every status says this many saves. */
  deltaOverride: number | undefined;
  /** Leaves `codeTemplatesChanged` out of every status, as an engine that does not send it. */
  omitTemplatesFlag = false;
  serverId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  user = 'made-up-user';
  password = 'made-up-pass phrase&=1';
  /** The engine's clock: every save and deploy takes the next second. */
  clock = 1_765_800_000_000;
  #session = 0;
  readonly #server: https.Server;

  private constructor() {
    this.#server = https.createServer(
      { key: this.certificate.key, cert: this.certificate.cert },
      (request, response) => {
        const chunks: Buffer[] = [];
        request.on('data', (chunk: Buffer) => chunks.push(chunk));
        request.on(
          'end',
          () => void this.#handle(request, Buffer.concat(chunks).toString(), response),
        );
      },
    );
  }

  /** `channels` deployed channels, each at saved and deployed revision 1. */
  static async start(channels = 0): Promise<FakeDeployEngine> {
    const fake = new FakeDeployEngine();
    for (let n = 1; n <= channels; n++) {
      fake.add(deployChannelId(n), `Made-up feed ${n}`);
      fake.deploy(deployChannelId(n));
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

  async close(): Promise<void> {
    this.#server.closeAllConnections();
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }

  #tick(): number {
    this.clock += 1000;
    return this.clock;
  }

  #channel(id: string): DeployChannel {
    const channel = this.channels.get(id);
    if (channel === undefined) throw new Error('no such fake channel');
    return channel;
  }

  /** Makes a channel: saved revision 1, not deployed. */
  add(id: string, name: string): void {
    this.channels.set(id, { name, revision: 1, lastModified: this.#tick(), deployed: undefined });
  }

  /** A save that changes something: revision + 1 and a new last-modified time. */
  save(id: string, times = 1): void {
    const channel = this.#channel(id);
    for (let n = 0; n < times; n++) {
      channel.revision += 1;
      channel.lastModified = this.#tick();
    }
  }

  /** Deploys (or redeploys) the saved revision, with a new deployment time. */
  deploy(id: string): void {
    const channel = this.#channel(id);
    const at = this.#tick();
    channel.deployed = { at, revision: channel.revision, templatesChanged: false };
    this.deploys.push({ id, at, revision: channel.revision });
  }

  undeploy(id: string): void {
    this.#channel(id).deployed = undefined;
  }

  /** Removes the channel, and with it its deployment. */
  remove(id: string): void {
    this.channels.delete(id);
  }

  /**
   * Removes the channel and makes it again under the same id: saved revision 1 again. With
   * `keepDeployed` the old deployed copy keeps running, as it would until the next deploy.
   */
  remake(id: string, keepDeployed = false): void {
    const old = this.#channel(id);
    this.channels.set(id, {
      name: old.name,
      revision: 1,
      lastModified: this.#tick(),
      deployed: keepDeployed ? old.deployed : undefined,
    });
  }

  /** A code template the channel uses is saved after its deploy. */
  saveTemplateOf(id: string): void {
    const deployed = this.#channel(id).deployed;
    if (deployed !== undefined) deployed.templatesChanged = true;
  }

  /** The engine restarts: every deployed channel is deployed again, with a new time. */
  restart(): void {
    for (const [id, channel] of this.channels) if (channel.deployed !== undefined) this.deploy(id);
    this.#session++;
  }

  /** The revision the engine deployed for this channel at this deployment time. */
  truth(id: string, deployedAt: number): number | undefined {
    return this.deploys.find((deploy) => deploy.id === id && deploy.at === deployedAt)?.revision;
  }

  count(match: (path: string) => boolean): number {
    return this.requests.filter((request) => match(request.path)).length;
  }

  #status(id: string, channel: DeployChannel): Record<string, unknown> {
    const stats = {
      entry: [{ 'com.mirth.connect.donkey.model.message.Status': 'RECEIVED', long: 0 }],
    };
    const base = {
      channelId: id,
      state: channel.deployed === undefined ? 'UNDEPLOYED' : 'STARTED',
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
      // As the engine: worked out now, saved minus deployed; 0 and no date when not deployed.
      deployedRevisionDelta:
        channel.deployed === undefined
          ? 0
          : (this.deltaOverride ?? channel.revision - channel.deployed.revision),
      ...(channel.deployed === undefined ? {} : { deployedDate: calendar(channel.deployed.at) }),
      ...(this.omitTemplatesFlag
        ? {}
        : { codeTemplatesChanged: channel.deployed?.templatesChanged ?? false }),
      childStatuses:
        channel.deployed === undefined
          ? null
          : {
              dashboardStatus: {
                ...base,
                name: 'Source',
                statusType: 'SOURCE_CONNECTOR',
                metaDataId: 0,
              },
            },
    };
  }

  #definition(id: string, channel: DeployChannel): unknown {
    return {
      channel: {
        '@version': '4.5.2',
        id,
        nextMetaDataId: 2,
        name: channel.name,
        description: 'Made-up feed.',
        revision: channel.revision,
        sourceConnector: {
          metaDataId: 0,
          name: 'sourceConnector',
          properties: {
            '@class': 'com.mirth.connect.connectors.js.JavaScriptReceiverProperties',
            script: `return '${MARKER}-source-script';`,
          },
          transformer: { elements: null, inboundDataType: 'RAW', outboundDataType: 'RAW' },
          filter: { elements: null },
          transportName: 'JavaScript Reader',
          mode: 'SOURCE',
          enabled: true,
          waitForPrevious: true,
        },
        destinationConnectors: {
          connector: {
            metaDataId: 1,
            name: 'Script writer',
            properties: {
              '@class': 'com.mirth.connect.connectors.js.JavaScriptDispatcherProperties',
              script: `logger.info('${MARKER}-writer-script');`,
            },
            transformer: { elements: null, inboundDataType: 'RAW', outboundDataType: 'RAW' },
            responseTransformer: { elements: null },
            filter: { elements: null },
            transportName: 'JavaScript Writer',
            mode: 'DESTINATION',
            enabled: true,
            waitForPrevious: true,
          },
        },
        preprocessingScript: `// ${MARKER}-pre`,
        postprocessingScript: `// ${MARKER}-post`,
        deployScript: `// ${MARKER}-deploy`,
        undeployScript: `// ${MARKER}-undeploy`,
        properties: { clearGlobalChannelMap: true, messageStorageMode: 'DEVELOPMENT' },
        exportData: {
          metadata: { enabled: true, lastModified: calendar(channel.lastModified) },
        },
      },
    };
  }

  async #handle(request: IncomingMessage, body: string, response: ServerResponse): Promise<void> {
    const url = new URL(request.url ?? '/', 'https://fake');
    const method = request.method ?? '';
    const path = url.pathname;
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
      const form = new URLSearchParams(body);
      const ok = form.get('username') === this.user && form.get('password') === this.password;
      if (ok) response.setHeader('Set-Cookie', [`${cookie}; Path=/api; Secure`]);
      return json(ok ? 200 : 401, {
        'com.mirth.connect.model.LoginStatus': { status: ok ? 'SUCCESS' : 'FAIL' },
      });
    }
    if (!(request.headers.cookie ?? '').includes(cookie)) return json(401, { status: '401' });
    if (method === 'POST' && path === '/api/users/_logout') {
      this.#session++;
      response.writeHead(204).end();
      return;
    }
    if (method === 'GET' && path === '/api/server/id') return text(this.serverId);
    this.requests.push({ method, path });
    this.onRequest?.(method, path, this.requests.length);
    if (this.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, this.delayMs));
    await this.gate?.(path);
    if (this.failing.has(path)) return json(500, { status: 'made-up' });
    if (method !== 'GET') return json(404, { status: '404' });
    if (path === '/api/server/version') return text('4.5.2');
    if (path === '/api/channels/statuses') {
      const list = [...this.channels].map(([id, channel]) => this.#status(id, channel));
      return json(200, { list: collapse('dashboardStatus', list) });
    }
    if (path === '/api/channels/statistics') {
      const list = [...this.channels.keys()].map((id) => ({
        serverId: this.serverId,
        channelId: id,
        received: 0,
        sent: 0,
        error: 0,
        filtered: 0,
        queued: 0,
      }));
      return json(200, { list: collapse('channelStatistics', list) });
    }
    if (path === '/api/channels/idsAndNames') {
      return json(200, {
        map: { entry: [...this.channels].map(([id, channel]) => ({ string: [id, channel.name] })) },
      });
    }
    if (path === '/api/server/channelMetadata') {
      return json(200, {
        map: {
          entry: [...this.channels].map(([id, channel]) => ({
            string: id,
            channelMetadata: {
              enabled: true,
              lastModified: calendar(channel.lastModified),
              pruningSettings: { archiveEnabled: false, pruneErroredMessages: false },
              userId: 1,
            },
          })),
        },
      });
    }
    if (path === '/api/channelgroups') return json(200, { list: null });
    if (path === '/api/server/channelTags') return json(200, { set: null });
    const one = /^\/api\/channels\/([0-9a-f-]{36})(\/status)?$/.exec(path);
    const id = one?.[1] ?? '';
    const channel = this.channels.get(id);
    if (one === null || channel === undefined) return json(404, { status: '404' });
    if (one[2] === '/status') {
      if (channel.deployed === undefined) return json(404, { status: '404' });
      return json(200, { dashboardStatus: this.#status(id, channel) });
    }
    // M20: as the engine, by the Accept header. A channel is asked for as XML.
    if (request.headers.accept === 'application/xml') {
      response.writeHead(200, { 'Content-Type': 'application/xml' });
      response.end(definitionXmlOf(this.#definition(id, channel)));
      return;
    }
    return json(200, this.#definition(id, channel));
  }
}
