import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli';
import { Gateway } from '../src/gateway';
import { fileLogger } from '../src/log';
import { describeProxy, noProxyMatches, openTunnel, proxyFor } from '../src/proxy';
import { StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';

// The link to Fivo through an HTTP proxy: a small CONNECT proxy made in the test, the fake
// hub behind it. Mutual TLS runs inside the tunnel, so the hub still sees the gateway's
// client certificate. The proxy's made-up password must never be printed.

const USER = 'made-up-proxy-user';
const PASSWORD = 'made-up-proxy-pass';

/** A minimal forward proxy: CONNECT only, optional Basic credentials, loopback only. */
class ConnectProxy {
  /** `host:port` of every tunnel opened. */
  readonly tunnels: string[] = [];
  refused = 0;
  requireAuth = false;
  readonly #server = http.createServer((_request, response) => {
    response.writeHead(405).end();
  });
  readonly #sockets = new Set<net.Socket>();

  static async start(): Promise<ConnectProxy> {
    const proxy = new ConnectProxy();
    proxy.#server.on('connect', (request, client: net.Socket, head: Buffer) => {
      const expected = `Basic ${Buffer.from(`${USER}:${PASSWORD}`).toString('base64')}`;
      if (proxy.requireAuth && request.headers['proxy-authorization'] !== expected) {
        proxy.refused++;
        client.end('HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n');
        return;
      }
      const [host = '', port = '443'] = (request.url ?? '').split(':');
      const upstream = net.connect(Number(port), host, () => {
        proxy.tunnels.push(request.url ?? '');
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length > 0) upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
      });
      for (const socket of [client, upstream]) {
        proxy.#sockets.add(socket);
        socket.on('close', () => proxy.#sockets.delete(socket));
      }
      upstream.on('error', () => client.destroy());
      client.on('error', () => upstream.destroy());
      client.on('close', () => upstream.destroy());
      upstream.on('close', () => client.destroy());
    });
    await new Promise<void>((resolve) => proxy.#server.listen(0, '127.0.0.1', resolve));
    return proxy;
  }

  get port(): number {
    return (this.#server.address() as AddressInfo).port;
  }

  async close(): Promise<void> {
    for (const socket of this.#sockets) socket.destroy();
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }
}

const timing = { backoffMinMs: 20, backoffMaxMs: 80, heartbeatMs: TEST_HEARTBEAT_MS, repollMs: 40 };
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
async function until(check: () => boolean, ms = 8000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error('condition not reached in time');
    await sleep(10);
  }
}

let hub: FakeHub | undefined;
let proxy: ConnectProxy | undefined;
let gateway: Gateway | undefined;
const folders: string[] = [];

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-proxy-'));
  folders.push(dir);
  return dir;
}

afterEach(async () => {
  await gateway?.stop();
  gateway = undefined;
  await hub?.close();
  hub = undefined;
  await proxy?.close();
  proxy = undefined;
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('proxy settings', () => {
  it('HTTPS_PROXY is used for the Fivo address unless NO_PROXY excludes it', () => {
    const target = 'https://fivo-gw.example.invalid';
    expect(proxyFor(target, {})).toBeUndefined();
    expect(proxyFor(target, { HTTP_PROXY: 'http://other.example.invalid:8080' })).toBeUndefined();
    const chosen = proxyFor(target, { HTTPS_PROXY: 'http://proxy.example.invalid:3128' });
    expect(chosen?.url.host).toBe('proxy.example.invalid:3128');
    expect(chosen?.source).toBe('HTTPS_PROXY');
    expect(proxyFor(target, { https_proxy: 'proxy.example.invalid:3128' })?.url.port).toBe('3128');
    for (const noProxy of [
      '*',
      'fivo-gw.example.invalid',
      '.example.invalid',
      'example.invalid',
      'other.test, fivo-gw.example.invalid:443',
    ]) {
      const env = { HTTPS_PROXY: 'http://proxy.example.invalid:3128', NO_PROXY: noProxy };
      expect(proxyFor(target, env), noProxy).toBeUndefined();
    }
    for (const noProxy of [
      'other.invalid',
      'gw.example.invalid.test',
      'fivo-gw.example.invalid:8443',
    ]) {
      const env = { HTTPS_PROXY: 'http://proxy.example.invalid:3128', no_proxy: noProxy };
      expect(proxyFor(target, env), noProxy).toBeDefined();
    }
    expect(noProxyMatches('127.0.0.1', '127.0.0.1', 443)).toBe(true);
    expect(noProxyMatches('', 'localhost', 443)).toBe(false);
  });

  it('refuses a proxy address it cannot use, and never prints credentials', () => {
    const target = 'https://fivo-gw.example.invalid';
    expect(() => proxyFor(target, { HTTPS_PROXY: 'https://proxy.example.invalid' })).toThrow(
      /HTTPS_PROXY must be an http:\/\/ proxy/,
    );
    expect(() => proxyFor(target, { HTTPS_PROXY: 'http://' })).toThrow(/HTTPS_PROXY/);
    const chosen = proxyFor(target, {
      HTTPS_PROXY: `http://${USER}:${PASSWORD}@proxy.example.invalid:3128`,
    });
    expect(chosen).toBeDefined();
    const text = chosen === undefined ? '' : describeProxy(chosen);
    expect(text).toBe('proxy.example.invalid:3128 (from HTTPS_PROXY)');
    expect(text).not.toContain(PASSWORD);
    expect(text).not.toContain(USER);
  });
});

describe('the link through a CONNECT proxy', () => {
  it('enrolls, connects with mutual TLS inside the tunnel, falls back to long-poll through it, and diagnose says which proxy', async () => {
    hub = await FakeHub.start();
    proxy = await ConnectProxy.start();
    proxy.requireAuth = true;
    const hubAuthority = new URL(hub.url).host;
    const proxyUrl = `http://${USER}:${PASSWORD}@127.0.0.1:${proxy.port}`;
    const env = { HTTPS_PROXY: proxyUrl };
    const state = new StateDir(tempDir());
    const ca = path.join(tempDir(), 'hub-ca.pem');
    fs.writeFileSync(ca, hub.caPem);
    const out: string[] = [];
    const cli = (args: string[], extra: Record<string, string> = {}): Promise<number> =>
      runCli(args, {
        env: { FIVO_GATEWAY_STATE: state.dir, FIVO_GATEWAY_STATUS_PORT: '1', ...env, ...extra },
        out: (line) => out.push(line),
      });

    // Enrollment goes through the proxy too.
    expect(
      await cli(['enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca]),
    ).toBe(0);
    expect(proxy.tunnels).toEqual([hubAuthority]);

    // The WebSocket: the hub only accepts an enrolled client certificate, so a proved link
    // means the certificate went end to end through the tunnel.
    gateway = new Gateway({ state, version: 'test', log: fileLogger(state), timing, env });
    await gateway.start();
    await until(() => gateway?.link.state === 'up' && (hub?.proofs ?? 0) === 1);
    expect(hub.sessionKinds).toEqual(['websocket']);
    expect(proxy.tunnels).toHaveLength(2);
    expect(gateway.status().link.proxy).toBe(`127.0.0.1:${proxy.port} (from HTTPS_PROXY)`);

    // Long-poll: every request is a tunnel of its own.
    hub.blockWebSocket = true;
    gateway.link.reconnect();
    await until(() => gateway?.link.transport === 'long-poll' && hub?.sessionKinds.length === 2);
    expect(hub.sessionKinds).toEqual(['websocket', 'long-poll']);
    expect(proxy.tunnels.length).toBeGreaterThan(3);
    expect(new Set(proxy.tunnels)).toEqual(new Set([hubAuthority]));
    expect(proxy.refused).toBe(0);

    // diagnose reports the proxy it used, without its credentials.
    out.length = 0;
    const code = await cli(['diagnose']);
    expect(out.filter((line) => line.startsWith('FAIL'))).toEqual([]);
    expect(code).toBe(0);
    expect(out.join('\n')).toContain(
      `proxy: using 127.0.0.1:${proxy.port} (from HTTPS_PROXY); it opened a tunnel to Fivo`,
    );
    expect(out.join('\n')).toContain('TLS to Fivo');
    // NO_PROXY for the Fivo address: direct, and diagnose says so.
    out.length = 0;
    const before = proxy.tunnels.length;
    expect(await cli(['diagnose'], { NO_PROXY: '127.0.0.1' })).toBe(0);
    expect(out.join('\n')).toContain('NO_PROXY excludes the Fivo address');
    // A proxy that refuses: diagnose fails and names the proxy and the answer.
    out.length = 0;
    expect(await cli(['diagnose'], { HTTPS_PROXY: `http://127.0.0.1:${proxy.port}` })).toBe(1);
    expect(out.join('\n')).toContain('the proxy answered 407 to CONNECT');
    expect(proxy.tunnels.length - before).toBeLessThanOrEqual(2);

    const everything = [...out, fs.readFileSync(path.join(state.dir, 'gateway.log'), 'utf8')].join(
      '\n',
    );
    expect(everything).not.toContain(PASSWORD);
    expect(JSON.stringify(gateway.status())).not.toContain(PASSWORD);
  });

  it('a proxy that refuses or is not there leaves the link down, with a clear reason', async () => {
    proxy = await ConnectProxy.start();
    proxy.requireAuth = true;
    await expect(
      openTunnel(new URL(`http://127.0.0.1:${proxy.port}`), 'fivo-gw.example.invalid', 443),
    ).rejects.toThrow('the proxy answered 407 to CONNECT');
    const port = proxy.port;
    await proxy.close();
    proxy = undefined;
    await expect(
      openTunnel(new URL(`http://127.0.0.1:${port}`), 'fivo-gw.example.invalid', 443),
    ).rejects.toThrow(/the proxy cannot be reached/);
  });
});
