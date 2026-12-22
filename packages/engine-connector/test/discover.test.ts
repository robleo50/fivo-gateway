/**
 * discoverEngine (M8g) against local TLS fakes only: the in-memory Mirth stand-in, a TLS
 * server that is not a Mirth, a plain TCP server, a closed port. All data is made up. The
 * recorded answers of a real 4.5.2 (test/fixtures) say what the three calls look like:
 * login 200 with LoginStatus and a cookie, server id and version as plain text.
 */
import fs from 'node:fs';
import https from 'node:https';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DISCOVER_FAILURES,
  DiscoverError,
  MirthClient,
  RuntimeAllowList,
  discoverEngine,
  readPeerFingerprint,
} from '../src/index';
import { FakeMirth } from './helpers/fake-mirth';
import type { FakeMirthOptions } from './helpers/fake-mirth';
import { makeSelfSignedCertificate } from './helpers/self-signed';

const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0)) await close();
});

async function mirth(options: FakeMirthOptions = {}): Promise<FakeMirth> {
  const fake = await FakeMirth.start(options);
  closers.push(() => fake.close());
  return fake;
}

/** A TLS server that answers every request the same way: not a Mirth. */
async function tlsServer(
  status: number,
  body: string,
  headers: Record<string, string | string[]> = {},
): Promise<{ url: string; fingerprint: string; requests: string[] }> {
  const certificate = makeSelfSignedCertificate('not-a-mirth');
  const requests: string[] = [];
  const server = https.createServer(
    { key: certificate.key, cert: certificate.cert },
    (req, res) => {
      requests.push(req.url ?? '');
      req.resume();
      res.writeHead(status, headers).end(body);
    },
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  closers.push(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  const port = (server.address() as AddressInfo).port;
  return { url: `https://127.0.0.1:${port}`, fingerprint: certificate.fingerprint, requests };
}

async function failure(run: Promise<unknown>): Promise<DiscoverError> {
  const error = await run.then(
    () => undefined,
    (thrown: unknown) => thrown,
  );
  expect(error).toBeInstanceOf(DiscoverError);
  return error as DiscoverError;
}

describe('discoverEngine', () => {
  it('reads the certificate, logs in pinned to it, reads id and version, and logs out', async () => {
    const fake = await mirth();
    const found = await discoverEngine({
      baseUrl: fake.url,
      credentials: { username: fake.user, password: fake.password },
    });
    expect(found).toEqual({
      fingerprint: fake.fingerprint.toUpperCase(),
      serverId: fake.serverId,
      version: '4.5.2',
      // M22 O1: this fake lists no connectors (404): no evidence either way.
      family: 'unclear',
    });
    expect(fake.requests.map((r) => `${r.method} ${r.path}`)).toEqual([
      'POST /api/users/_login',
      'GET /api/server/id',
      'GET /api/server/version',
      'GET /api/extensions/connectors',
      'POST /api/users/_logout',
    ]);
  });

  it('M22 O1: the family comes from the connectors, never from the name or the version', async () => {
    const cases: [FakeMirthOptions, string][] = [
      [{ connectorUrls: ['https://openintegrationengine.org'], version: '4.7.0' }, 'oie'],
      [{ connectorUrls: ['http://www.mirthcorp.com'], version: '4.5.2' }, 'mirth'],
      // A server named OIE whose connectors are Mirth's stays Mirth, and the reverse.
      [{ connectorUrls: ['http://www.mirthcorp.com'], serverName: 'OIE' }, 'mirth'],
      [{ connectorUrls: ['https://openintegrationengine.org'], serverName: 'Mirth' }, 'oie'],
      // A version number OIE uses says nothing on its own.
      [{ version: '4.7.0' }, 'unclear'],
      [
        { connectorUrls: ['https://openintegrationengine.org', 'http://www.mirthcorp.com'] },
        'unclear',
      ],
      [{ connectorUrls: [] }, 'unclear'],
    ];
    for (const [options, family] of cases) {
      const fake = await mirth(options);
      const found = await discoverEngine({
        baseUrl: fake.url,
        credentials: { username: fake.user, password: fake.password },
      });
      expect(found.family, JSON.stringify(options)).toBe(family);
      // The name is never asked for.
      expect(fake.requests.map((r) => r.path)).not.toContain('/api/server/about');
    }
  });

  it('M22 O1: a failed connectors read is unclear, not a failed discovery', async () => {
    const fake = await mirth({
      connectorUrls: ['https://openintegrationengine.org'],
      failOn: (r) => (r.path === '/api/extensions/connectors' ? 500 : undefined),
    });
    const found = await discoverEngine({
      baseUrl: fake.url,
      credentials: { username: fake.user, password: fake.password },
    });
    expect(found.family).toBe('unclear');
    expect(fake.requests.at(-1)?.path).toBe('/api/users/_logout');
  });

  it('M22 O1: the map reads send Accept: application/xml on the wire', async () => {
    const fake = await mirth();
    const client = new MirthClient({
      target: fake.url,
      fingerprint: fake.fingerprint,
      allowList: new RuntimeAllowList(),
    });
    await client.login(fake.user, fake.password);
    await client.request({ method: 'GET', path: '/api/extensions/globalmapviewer/maps/global' });
    await client.request({
      method: 'GET',
      path: '/api/extensions/globalmapviewer/maps/11111111-2222-4333-8444-555555555555',
    });
    const maps = fake.requests.filter((r) => r.path.includes('globalmapviewer'));
    expect(maps.map((r) => r.headers.accept)).toEqual(['application/xml', 'application/xml']);
    await client.logout();
  });

  it('matches what the recorded 4.5.2 answers look like', () => {
    const dir = path.join(import.meta.dirname, 'fixtures', 'mirth-4.5.2', 'phase-a');
    const read = (file: string) =>
      JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8')) as {
        path: string;
        status: number;
        shape: unknown;
        headers: Record<string, string>;
      };
    const login = read('a01-login.json');
    expect(login.path).toBe('/api/users/_login');
    expect(login.status).toBe(200);
    expect(Object.keys(login.shape as object)).toEqual(['com.mirth.connect.model.LoginStatus']);
    for (const file of ['a02-server-id.json', 'a03-server-version.json']) {
      const call = read(file);
      expect(call.status).toBe(200);
      expect(call.shape).toBe('string');
      expect(call.headers['content-type']).toBe('text/plain');
    }
  });

  it('login_refused: a Mirth that refuses the login; the fingerprint was read, nothing else asked', async () => {
    const fake = await mirth();
    const error = await failure(
      discoverEngine({
        baseUrl: fake.url,
        credentials: { username: fake.user, password: 'wrong' },
      }),
    );
    expect(error.code).toBe('login_refused');
    expect(error.fingerprint).toBe(fake.fingerprint.toUpperCase());
    expect(fake.requests.map((r) => r.path)).toEqual(['/api/users/_login']);
  });

  it('login_refused with an empty login too (what the live check sends)', async () => {
    const fake = await mirth();
    const error = await failure(
      discoverEngine({ baseUrl: fake.url, credentials: { username: '', password: '' } }),
    );
    expect(error.code).toBe('login_refused');
  });

  it('not_mirth: a TLS server whose answers are not a Mirth login', async () => {
    for (const [status, body] of [
      [404, '<html>made-up page</html>'],
      [401, '{"message":"made-up"}'],
      [200, '{"ok":true}'],
    ] as const) {
      const other = await tlsServer(status, body);
      const error = await failure(
        discoverEngine({ baseUrl: other.url, credentials: { username: 'u', password: 'p' } }),
      );
      expect(error.code, String(status)).toBe('not_mirth');
      expect(error.fingerprint).toBe(other.fingerprint.toUpperCase());
    }
  });

  it('not_mirth: a login that is accepted but a server id that is not an id', async () => {
    const fake = await mirth({ serverId: 'made up <b>text</b> with spaces' });
    const error = await failure(
      discoverEngine({
        baseUrl: fake.url,
        credentials: { username: fake.user, password: fake.password },
      }),
    );
    expect(error.code).toBe('not_mirth');
    // Logged out all the same.
    expect(fake.requests.at(-1)?.path).toBe('/api/users/_logout');
  });

  it('unreachable: nothing listens on the port', async () => {
    const server = net.createServer();
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    const error = await failure(
      discoverEngine({
        baseUrl: `https://127.0.0.1:${port}`,
        credentials: { username: 'u', password: 'p' },
      }),
    );
    expect(error.code).toBe('unreachable');
    expect(error.fingerprint).toBeUndefined();
  });

  it('tls_failed: the port answers, but not with TLS', async () => {
    const open: net.Socket[] = [];
    const server = net.createServer((socket) => {
      open.push(socket);
      socket.on('error', () => undefined);
      socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    closers.push(async () => {
      for (const socket of open) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    });
    const port = (server.address() as AddressInfo).port;
    const error = await failure(
      discoverEngine({
        baseUrl: `https://127.0.0.1:${port}`,
        credentials: { username: 'u', password: 'p' },
      }),
    );
    expect(error.code).toBe('tls_failed');
  });

  it('timeout: a server that accepts the connection and never answers', async () => {
    const sockets: net.Socket[] = [];
    const server = net.createServer((socket) => {
      socket.on('error', () => undefined);
      sockets.push(socket);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    closers.push(async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    });
    const port = (server.address() as AddressInfo).port;
    const started = Date.now();
    const error = await failure(
      discoverEngine({
        baseUrl: `https://127.0.0.1:${port}`,
        credentials: { username: 'u', password: 'p' },
        timeoutMs: 300,
      }),
    );
    expect(error.code).toBe('timeout');
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('never puts the login or any text of the server into an error', async () => {
    const secret = 'made-up-secret-pass';
    const fake = await mirth({ echo: 'made-up engine text' });
    const refused = await failure(
      discoverEngine({
        baseUrl: fake.url,
        credentials: { username: 'made-up-name', password: secret },
      }),
    );
    const text = `${refused.message} ${refused.stack ?? ''} ${JSON.stringify(refused)}`;
    expect(text).not.toContain(secret);
    expect(text).not.toContain('made-up-name');
    expect(text).not.toContain('made-up engine text');
    expect(DISCOVER_FAILURES).toContain(refused.code);
    expect(refused.message).toBe('discovery failed: login_refused');
  });

  it('readPeerFingerprint writes nothing to the server', async () => {
    const fake = await mirth();
    const port = Number(new URL(fake.url).port);
    expect(await readPeerFingerprint('127.0.0.1', port, 5000)).toBe(fake.fingerprint.toUpperCase());
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(fake.requests).toEqual([]);
    expect(fake.bytesReceived).toBe(0);
  });
});

describe('M23: the certificate a login was sealed for', () => {
  const logins = (fake: FakeMirth): number =>
    fake.requests.filter((r) => r.path === '/api/users/_login').length;
  const other = Array.from({ length: 32 }, () => '0A').join(':');

  it('the expected certificate, in either case: discovered as before, exactly one login', async () => {
    for (const write of [
      (text: string) => text.toUpperCase(),
      (text: string) => text.toLowerCase(),
    ]) {
      const fake = await mirth();
      const found = await discoverEngine({
        baseUrl: fake.url,
        credentials: { username: fake.user, password: fake.password },
        expectedFingerprint: write(fake.fingerprint),
      });
      expect(found.fingerprint).toBe(fake.fingerprint.toUpperCase());
      expect(found.serverId).toBe(fake.serverId);
      expect(logins(fake)).toBe(1);
    }
  });

  it('another certificate: cert_mismatch after one TLS contact, and no request at all', async () => {
    const fake = await mirth();
    expect(other).not.toBe(fake.fingerprint.toUpperCase());
    const error = await failure(
      discoverEngine({
        baseUrl: fake.url,
        credentials: { username: fake.user, password: fake.password },
        expectedFingerprint: other,
      }),
    );
    expect(error.code).toBe('cert_mismatch');
    expect(error.message).toBe('discovery failed: cert_mismatch');
    await new Promise((resolve) => setTimeout(resolve, 100));
    // One connection, on which the certificate was read. The gateway closes it the moment
    // it has the certificate, so the server may not count the handshake as finished.
    expect(fake.connections).toBe(1);
    expect(fake.tlsConnections).toBeLessThanOrEqual(1);
    expect(fake.requests).toEqual([]);
    expect(fake.bytesReceived).toBe(0);
    expect(logins(fake)).toBe(0);

    // Positive control: the same server and login without the lock are discovered, and the
    // counters see it.
    await discoverEngine({
      baseUrl: fake.url,
      credentials: { username: fake.user, password: fake.password },
    });
    expect(logins(fake)).toBe(1);
    expect(fake.connections).toBeGreaterThan(1);
    expect(fake.tlsConnections).toBeGreaterThan(0);
    expect(fake.bytesReceived).toBeGreaterThan(0);
  });

  it('an expected certificate that cannot be read is a mismatch, never no lock', async () => {
    for (const unreadable of ['', 'not-a-fingerprint', 'AB:CD', `${other}:0A`, other.slice(1)]) {
      const fake = await mirth();
      const error = await failure(
        discoverEngine({
          baseUrl: fake.url,
          credentials: { username: fake.user, password: fake.password },
          expectedFingerprint: unreadable,
        }),
      );
      expect(error.code, unreadable).toBe('cert_mismatch');
      expect(fake.requests, unreadable).toEqual([]);
    }
  });

  it('one attempt: a refused login is not tried again', async () => {
    const fake = await mirth();
    const error = await failure(
      discoverEngine({
        baseUrl: fake.url,
        credentials: { username: fake.user, password: 'made-up-wrong' },
        expectedFingerprint: fake.fingerprint,
      }),
    );
    expect(error.code).toBe('login_refused');
    expect(logins(fake)).toBe(1);
  });

  it('both M23 codes are fixed failure codes', () => {
    expect(DISCOVER_FAILURES).toContain('address_mismatch');
    expect(DISCOVER_FAILURES).toContain('cert_mismatch');
    expect(DISCOVER_FAILURES).toHaveLength(7);
  });
});
