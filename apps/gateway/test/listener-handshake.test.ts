import { X509Certificate, createHash } from 'node:crypto';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { afterEach, describe, expect, it } from 'vitest';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { probeHandshake } from '../src/cert-install-reads';

// M35 F2a, fix round 1 (d): what `certificate.listener_handshake` is wired to in the real
// gateway (gateway.ts: `handshake: probeHandshake`), against real sockets on 127.0.0.1. The
// certificate and key are made in this run.

const open: net.Server[] = [];
afterEach(async () => {
  for (const one of open.splice(0)) await new Promise((resolve) => one.close(resolve));
});
const listen = async (server: net.Server): Promise<number> => {
  open.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return (server.address() as AddressInfo).port;
};

describe('probeHandshake: the existing probe code, one handshake', () => {
  it('a TLS listener: ok and the fingerprint of the leaf it presents, and no application byte arrives', async () => {
    const made = makeSelfSignedCertificate('made-up-listener');
    const got: Buffer[] = [];
    const port = await listen(
      tls.createServer({ key: made.key, cert: made.cert }, (socket) => {
        socket.on('data', (chunk: Buffer) => got.push(chunk));
        socket.on('error', () => undefined);
      }),
    );
    const seen = await probeHandshake('127.0.0.1', port);
    expect(seen).toEqual({
      outcome: 'ok',
      leaf: createHash('sha256').update(new X509Certificate(made.cert).raw).digest('hex'),
    });
    expect(Buffer.concat(got).length).toBe(0);
  });

  it('a plain listener: no_tls; a port nobody listens on: refused', async () => {
    const port = await listen(
      net.createServer((socket) => {
        socket.on('error', () => undefined);
        socket.on('data', () => socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'));
      }),
    );
    expect(await probeHandshake('127.0.0.1', port)).toEqual({ outcome: 'no_tls', leaf: null });
    const closed = net.createServer();
    const free = await listen(closed);
    await new Promise((resolve) => closed.close(resolve));
    open.pop();
    expect(await probeHandshake('127.0.0.1', free)).toEqual({ outcome: 'refused', leaf: null });
  });
});
