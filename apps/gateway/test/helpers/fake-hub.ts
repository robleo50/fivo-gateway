/**
 * A fake Fivo hub for the gateway tests: a throwaway root and intermediate CA (the hub trusts
 * only the root, as the edge does; the intermediate signs gateway certificates), the
 * enrollment route, the WebSocket,
 * the long-poll routes and a throwaway Ed25519 command-signing key. Everything is made in the
 * test process and listens on 127.0.0.1 only.
 */
import {
  X509Certificate,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import https from 'node:https';
import type { AddressInfo, Socket } from 'node:net';
import type { DetailedPeerCertificate, TLSSocket } from 'node:tls';
import { WebSocketServer } from 'ws';
import { fromBase64Url, makeEnvelope, parseEnvelope, toBase64Url } from '@fivo/protocol';
import type { AnyEnvelope, MessageType, Payload } from '@fivo/protocol';
import {
  exportSigningPublicKey,
  generateSigningKeyPair,
  proofBytes,
  recoverBytes,
  signBody,
} from '@fivo/protocol/signing';
import { ECDSA_SHA256, commonName, sequence, tlv, toPem } from '../../src/state';

type PeerCertificate = Omit<DetailedPeerCertificate, 'issuerCertificate' | 'raw'> & {
  raw?: Buffer;
  issuerCertificate?: PeerCertificate;
};

/**
 * The gateway's heartbeat interval in the tests against this hub. The link closes after three
 * silent intervals. At 150 ms that was 450 ms: one stall of a busy CI runner closed a healthy
 * link in the middle of a test. 500 ms gives 1.5 s. Same value as apps/api's test harness.
 */
export const TEST_HEARTBEAT_MS = 500;

const utc = (date: Date): Buffer =>
  tlv(0x17, Buffer.from(date.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const spkiOf = (key: KeyObject): Buffer =>
  createPublicKey(key).export({ type: 'spki', format: 'der' });

const ROOT_NAME = 'fake-fivo-gateway-root';
const INTERMEDIATE_NAME = 'fake-fivo-gateway-ca';

/** Signs an X.509 v3 certificate with a throwaway CA key. */
function certificate(o: {
  subject: string;
  issuer: string;
  spki: Buffer;
  signer: KeyObject;
  ca?: boolean;
  sans?: Buffer[];
  days?: number;
}): string {
  const serial = randomBytes(8);
  serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x01;
  const day = 86_400_000;
  const extensions = [
    sequence(
      Buffer.from('0603551d13', 'hex'),
      Buffer.from('0101ff', 'hex'),
      tlv(0x04, sequence(...(o.ca ? [Buffer.from('0101ff', 'hex')] : []))),
    ),
    ...(o.sans ? [sequence(Buffer.from('0603551d11', 'hex'), tlv(0x04, sequence(...o.sans)))] : []),
  ];
  const tbs = sequence(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, serial),
    ECDSA_SHA256,
    commonName(o.issuer),
    sequence(utc(new Date(Date.now() - day)), utc(new Date(Date.now() + (o.days ?? 30) * day))),
    commonName(o.subject),
    o.spki,
    tlv(0xa3, sequence(...extensions)),
  );
  const signature = sign('sha256', tbs, o.signer);
  return toPem('CERTIFICATE', sequence(tbs, ECDSA_SHA256, tlv(0x03, Buffer.from([0]), signature)));
}

function readTlv(der: Buffer, at: number): { body: number; end: number } {
  const first = der[at + 1] ?? 0;
  if (first < 0x80) return { body: at + 2, end: at + 2 + first };
  const count = first & 0x7f;
  let length = 0;
  for (let index = 0; index < count; index++) length = (length << 8) | (der[at + 2 + index] ?? 0);
  return { body: at + 2 + count, end: at + 2 + count + length };
}

/** Checks a PKCS#10 request's own signature and returns its public key. */
function publicKeyOfCsr(pem: string): Buffer {
  const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
  const info = readTlv(der, readTlv(der, 0).body);
  const infoStart = readTlv(der, 0).body;
  const version = readTlv(der, info.body);
  const subject = readTlv(der, version.end);
  const spki = der.subarray(subject.end, readTlv(der, subject.end).end);
  const algorithm = readTlv(der, info.end);
  const signature = readTlv(der, algorithm.end);
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const ok = verify(
    'sha256',
    der.subarray(infoStart, info.end),
    key,
    der.subarray(signature.body + 1, signature.end),
  );
  if (!ok) throw new Error('bad CSR signature');
  return spki;
}

interface Session {
  kind: 'websocket' | 'long-poll';
  nonce: string;
  key: KeyObject;
  proved: boolean;
  deliver: (envelope: AnyEnvelope) => void;
  close: () => void;
}

interface PollSession extends Session {
  outbox: AnyEnvelope[];
  wake: (() => void) | undefined;
}

export class FakeHub {
  readonly orgId = 'org-1';
  readonly gatewayId = 'gw-1';
  readonly commandKeys = generateSigningKeyPair();
  /** The root: signs the intermediate and the hub's own server certificate. */
  readonly caKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  /** The root certificate: all the hub trusts for client certificates. */
  readonly caPem: string;
  /** The intermediate: signs gateway certificates. Not in the hub's trust store. */
  readonly intermediateKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  readonly intermediatePem: string;
  /**
   * Per TLS connection that presented a client certificate: how many certificates it
   * presented that are not a root (leaf and intermediates), and whether the hub, trusting
   * only the root, accepted them.
   */
  readonly presented: { certificates: number; authorized: boolean }[] = [];
  readonly tokens = new Set(['made-up-enrollment-token-0001']);
  /** Bodies of every enroll and renew request, as text. */
  readonly enrollBodies: string[] = [];
  /** Bodies of every goodbye request that came with an enrolled certificate, parsed. */
  readonly goodbyes: unknown[] = [];
  /** What /gateway/goodbye does: answer, refuse as an unknown gateway, or never answer. */
  goodbyeAnswer: 'recorded' | 'refused' | 'silent' = 'recorded';
  /**
   * Every request to the two recovery routes (M12 D): the path, and whether the TLS
   * connection it came on presented any client certificate, valid or not.
   */
  readonly recoverRequests: { path: string; clientCertificate: boolean }[] = [];
  /** What the recovery routes do: work, refuse as the api refuses, or answer 503. */
  recoverAnswer: 'ok' | 'refused' | 'unavailable' = 'ok';
  /** Recoveries that went through. */
  recoveries = 0;
  readonly #recoverNonces = new Set<string>();
  /** The public key of the certificate issued last: what a recovery proof is checked against. */
  #currentKey: KeyObject | undefined;
  /** Messages from the gateway after its proof. */
  readonly received: AnyEnvelope[] = [];
  readonly sessionKinds: string[] = [];
  sealingPublicKey = '';
  proofs = 0;
  /** The payload of the last proof that held. */
  lastProof: Payload<'proof'> | undefined;
  failedProofs = 0;
  blockWebSocket = false;
  /** The long-poll routes answer 503: the WebSocket is the only way in. */
  blockLongPoll = false;
  /** The hub's clock runs this far ahead of the machine's. */
  skewMs = 0;
  holdMs = 150;
  /**
   * Long-poll only: the answer to the POST that carried the proof is kept back until the
   * gateway's next poll arrives, which it sends only after it has read the poll answer that
   * carried the config. So the config always reaches the gateway before its proof POST
   * returns: an order the network allows (two connections), made certain here.
   */
  answerProofAfterNextPoll = false;
  /** Called right after the config has been sent to a gateway that has just proved itself. */
  afterProof: (() => void) | undefined;
  #heldAnswers: (() => void)[] = [];
  certificateDays = 30;
  #offline = false;
  #config: unknown;
  #configSeq = 0;
  #session: Session | undefined;
  readonly #enrolled = new Map<string, KeyObject>();
  readonly #polls = new Map<string, PollSession>();
  readonly #sockets = new Set<Socket>();
  readonly #server: https.Server;
  readonly #sockets2 = new WebSocketServer({ noServer: true });
  #beat: NodeJS.Timeout | undefined;

  private constructor() {
    this.caPem = certificate({
      subject: ROOT_NAME,
      issuer: ROOT_NAME,
      spki: spkiOf(this.caKey),
      signer: this.caKey,
      ca: true,
    });
    this.intermediatePem = certificate({
      subject: INTERMEDIATE_NAME,
      issuer: ROOT_NAME,
      spki: spkiOf(this.intermediateKey),
      signer: this.caKey,
      ca: true,
    });
    const serverKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
    const serverCert = certificate({
      subject: 'fake-hub',
      issuer: ROOT_NAME,
      spki: spkiOf(serverKey),
      signer: this.caKey,
      sans: [tlv(0x87, Buffer.from([127, 0, 0, 1]))],
    });
    this.#server = https.createServer(
      {
        key: serverKey.export({ type: 'pkcs8', format: 'pem' }),
        cert: serverCert,
        ca: [this.caPem],
        requestCert: true,
        rejectUnauthorized: false,
      },
      (request, response) => {
        const chunks: Buffer[] = [];
        request.on('data', (chunk: Buffer) => chunks.push(chunk));
        request.on('end', () => this.#route(request, Buffer.concat(chunks).toString(), response));
      },
    );
    this.#server.on('connection', (socket) => {
      if (this.#offline) return void socket.destroy();
      this.#sockets.add(socket);
      socket.on('close', () => this.#sockets.delete(socket));
    });
    this.#server.on('secureConnection', (socket) => {
      // The chain as the peer presented it. Node adds the root from the trust store when it
      // can; a root (its own issuer) is not counted, so the number is what was on the wire.
      let certificate = socket.getPeerCertificate(true) as PeerCertificate | undefined;
      if (certificate === undefined || certificate.raw === undefined) return;
      const seen = new Set<string>();
      let certificates = 0;
      while (certificate !== undefined && !seen.has(certificate.fingerprint256)) {
        seen.add(certificate.fingerprint256);
        if (certificate.issuerCertificate !== certificate) certificates++;
        certificate = certificate.issuerCertificate;
      }
      this.presented.push({ certificates, authorized: socket.authorized });
    });
    this.#server.on('upgrade', (request, socket, head) => {
      const key = this.#client(request);
      if (this.blockWebSocket || key === undefined || request.url !== '/gateway') {
        socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        return;
      }
      this.#sockets2.handleUpgrade(request, socket, head, (ws) => {
        const session: Session = {
          kind: 'websocket',
          nonce: toBase64Url(randomBytes(24)),
          key,
          proved: false,
          deliver: (envelope) => ws.send(JSON.stringify(envelope)),
          close: () => ws.terminate(),
        };
        ws.on('message', (data) => this.#fromGateway(session, JSON.parse(String(data))));
        this.#hello(session);
      });
    });
  }

  static async start(heartbeatMs = 100): Promise<FakeHub> {
    const hub = new FakeHub();
    await new Promise<void>((resolve) => hub.#server.listen(0, '127.0.0.1', resolve));
    hub.#beat = setInterval(() => hub.send('heartbeat', { server_time: hub.now() }), heartbeatMs);
    return hub;
  }

  get url(): string {
    return `https://127.0.0.1:${(this.#server.address() as AddressInfo).port}`;
  }

  now(): number {
    return Date.now() + this.skewMs;
  }

  /** Offline: every connection is cut and new ones are refused, like a pulled cable. */
  setOffline(offline: boolean): void {
    this.#offline = offline;
    if (!offline) return;
    this.#session = undefined;
    for (const poll of this.#polls.values()) poll.wake?.();
    this.#polls.clear();
    for (const socket of this.#sockets) socket.destroy();
  }

  async close(): Promise<void> {
    clearInterval(this.#beat);
    this.setOffline(true);
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }

  /** Signs a config with the next sequence number; sent now and after every proof. */
  setConfig(engines: unknown[], overrides: Record<string, unknown> = {}): void {
    const body = {
      org_id: this.orgId,
      gateway_id: this.gatewayId,
      seq: ++this.#configSeq,
      issued_at: this.now(),
      engines,
      ...overrides,
    };
    this.#config = signBody('config', body, this.commandKeys.privateKey);
    this.send('config', this.#config as Payload<'config'>);
  }

  send<T extends MessageType>(type: T, payload: Payload<T>): void {
    if (this.#session?.proved)
      this.#session.deliver(makeEnvelope(type, payload, this.now()) as AnyEnvelope);
  }

  sendRaw(value: unknown): void {
    this.#session?.deliver(value as AnyEnvelope);
  }

  /** Sends a signed command and returns its id. A null engine: a gateway tool, no engine_id. */
  command(
    tool: string,
    engineId: string | null,
    overrides: Record<string, unknown> = {},
    key = this.commandKeys.privateKey,
  ): string {
    const id = `cmd-${toBase64Url(randomBytes(6))}`;
    const body = {
      id,
      org_id: this.orgId,
      gateway_id: this.gatewayId,
      ...(engineId === null ? {} : { engine_id: engineId }),
      tool,
      args: {},
      issued_at: this.now(),
      deadline: this.now() + 5000,
      ...overrides,
    };
    this.send('command', signBody('command', body, key));
    return String(body.id);
  }

  /** Waits for a message from the gateway that matches. */
  async waitFor<T extends MessageType>(
    type: T,
    match: (payload: Payload<T>) => boolean = () => true,
    from = 0,
    timeoutMs = 5000,
  ): Promise<Payload<T>> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = this.received
        .slice(from)
        .find((e) => e.type === type && match(e.payload as Payload<T>));
      if (found !== undefined) return found.payload as Payload<T>;
      if (Date.now() > deadline) throw new Error(`no ${type} from the gateway in ${timeoutMs} ms`);
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }

  #client(request: IncomingMessage): KeyObject | undefined {
    const socket = request.socket as TLSSocket;
    if (!socket.authorized) return undefined;
    return this.#enrolled.get(socket.getPeerX509Certificate()?.fingerprint256 ?? '');
  }

  #issue(csr: string): { certificate: string; chain: string } {
    const spki = publicKeyOfCsr(csr);
    const pem = certificate({
      subject: this.gatewayId,
      issuer: INTERMEDIATE_NAME,
      spki,
      signer: this.intermediateKey,
      days: this.certificateDays,
      sans: [tlv(0x86, Buffer.from(`urn:fivo:org:${this.orgId}:gateway:${this.gatewayId}`))],
    });
    const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
    const fingerprint = new X509Certificate(der).fingerprint256;
    this.#currentKey = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    this.#enrolled.set(fingerprint, this.#currentKey);
    // As the api does: the intermediate first, then the rest of the chain (the root).
    return { certificate: pem, chain: this.intermediatePem + this.caPem };
  }

  #hello(session: Session): void {
    session.deliver(
      makeEnvelope(
        'hello',
        { nonce: session.nonce, server_time: this.now() },
        this.now(),
      ) as AnyEnvelope,
    );
  }

  #fromGateway(session: Session, raw: unknown): void {
    const envelope = parseEnvelope(raw);
    if (envelope.type === 'proof') {
      const { nonce, signature } = envelope.payload;
      const ok =
        nonce === session.nonce &&
        verify('sha256', proofBytes(nonce), session.key, fromBase64Url(signature));
      if (!ok) {
        this.failedProofs++;
        return session.close();
      }
      session.proved = true;
      this.lastProof = envelope.payload;
      this.proofs++;
      this.sessionKinds.push(session.kind);
      this.#session = session;
      if (this.#config !== undefined) this.send('config', this.#config as Payload<'config'>);
      this.afterProof?.();
      return;
    }
    if (session.proved && envelope.type !== 'heartbeat') this.received.push(envelope);
  }

  #route(request: IncomingMessage, text: string, response: ServerResponse): void {
    const answer = (status: number, value: unknown): void => {
      response.writeHead(status, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify(value));
    };
    const body = JSON.parse(text || '{}') as Record<string, unknown>;
    if (request.method !== 'POST') return answer(405, {});
    if (request.url === '/gateway/enroll') {
      this.enrollBodies.push(text);
      if (!this.tokens.delete(String(body.token))) return answer(403, { error: 'token' });
      this.sealingPublicKey = String(body.sealing_public_key);
      return answer(200, {
        gateway_id: this.gatewayId,
        org_id: this.orgId,
        ...this.#issue(String(body.csr)),
        command_public_key: exportSigningPublicKey(this.commandKeys.publicKey),
      });
    }
    if (request.url === '/gateway/recover/challenge' || request.url === '/gateway/recover') {
      const peer = (request.socket as TLSSocket).getPeerCertificate() as object | null;
      this.recoverRequests.push({
        path: request.url,
        clientCertificate: peer !== null && Object.keys(peer).length > 0,
      });
      if (this.recoverAnswer === 'unavailable') return answer(503, {});
      if (request.url === '/gateway/recover/challenge') {
        // Answered alike whatever happens next, as the api does.
        const nonce = toBase64Url(randomBytes(32));
        this.#recoverNonces.add(nonce);
        return answer(200, { nonce, expires_in: 60 });
      }
      const refused = (): void =>
        answer(401, { error: 'recovery_refused', message: 'made-up refusal' });
      const old = this.#currentKey;
      const nonce = String(body.nonce);
      if (this.recoverAnswer === 'refused' || old === undefined) return refused();
      if (!this.#recoverNonces.delete(nonce) || body.gateway_id !== this.gatewayId) {
        return refused();
      }
      const csr = String(body.csr);
      const proof = recoverBytes({ nonce, gatewayId: this.gatewayId, csr });
      if (!verify('sha256', proof, old, fromBase64Url(String(body.signature)))) return refused();
      const oldSpki = old.export({ type: 'spki', format: 'der' });
      if (publicKeyOfCsr(csr).equals(oldSpki)) return refused();
      this.enrollBodies.push(text);
      this.recoveries++;
      return answer(200, this.#issue(csr));
    }
    const key = this.#client(request);
    if (key === undefined) return answer(404, {});
    if (request.url === '/gateway/goodbye') {
      this.goodbyes.push(body);
      if (this.goodbyeAnswer === 'silent') return;
      if (this.goodbyeAnswer === 'refused') return answer(401, { error: 'unauthorized' });
      return answer(200, { status: 'recorded' });
    }
    if (request.url === '/gateway/renew') {
      this.enrollBodies.push(text);
      return answer(200, this.#issue(String(body.csr)));
    }
    if (
      this.blockLongPoll &&
      (request.url === '/gateway/poll' || request.url === '/gateway/send')
    ) {
      return answer(503, {});
    }
    if (request.url === '/gateway/poll') {
      let id = String(body.session);
      let poll = this.#polls.get(id);
      // Nothing waiting for this poll: the config went out in an earlier answer, and the
      // gateway has read that answer, or it would not be polling again.
      if (poll?.proved && poll.outbox.length === 0) {
        for (const release of this.#heldAnswers.splice(0)) release();
      }
      if (poll === undefined) {
        id = toBase64Url(randomBytes(9));
        const created: PollSession = {
          kind: 'long-poll',
          nonce: toBase64Url(randomBytes(24)),
          key,
          proved: false,
          outbox: [],
          wake: undefined,
          deliver: (envelope) => {
            created.outbox.push(envelope);
            created.wake?.();
          },
          close: () => this.#polls.delete(id),
        };
        poll = created;
        this.#polls.set(id, poll);
        this.#hello(poll);
      }
      const held = poll;
      const flush = (): void => {
        clearTimeout(timer);
        held.wake = undefined;
        answer(200, { session: id, messages: held.outbox.splice(0) });
      };
      const timer = setTimeout(flush, this.holdMs);
      if (held.outbox.length > 0) flush();
      else held.wake = flush;
      return;
    }
    if (request.url === '/gateway/send') {
      const poll = this.#polls.get(String(body.session));
      if (poll === undefined) return answer(409, {});
      const wasProved = poll.proved;
      for (const message of body.messages as unknown[]) this.#fromGateway(poll, message);
      if (this.answerProofAfterNextPoll && !wasProved && poll.proved) {
        this.#heldAnswers.push(() => answer(200, { ok: true }));
        return;
      }
      return answer(200, { ok: true });
    }
    answer(404, {});
  }
}
