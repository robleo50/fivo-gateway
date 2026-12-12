/**
 * Enrollment and renewal. The gateway makes its own keys: a P-256 key for the client
 * certificate and an X25519 key that engine credentials are sealed to. Only the certificate
 * request and the two public keys are ever sent; no private key leaves this machine.
 */
import { X509Certificate, generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import tls from 'node:tls';
import { enrollResponseSchema, goodbyeResponseSchema, renewResponseSchema } from '@fivo/protocol';
import type { GoodbyeRequest } from '@fivo/protocol';
import { importSigningPublicKey } from '@fivo/protocol/signing';
import { postJson } from './link';
import { FILES, makeCsr, makeTlsKey } from './state';
import type { Identity, StateDir } from './state';

export interface EnrollOptions {
  token: string;
  /** `https://host[:port]` of Fivo's gateway address. */
  url: string;
  /** A PEM file with the CA of the hub's server certificate, when it is not a public one. */
  caFile?: string;
  /** Where HTTPS_PROXY and NO_PROXY are read from. Defaults to the process environment. */
  env?: Record<string, string | undefined>;
}

function hubUrl(input: string): string {
  const url = new URL(input);
  if (url.protocol !== 'https:') throw new Error('the Fivo address must use https');
  return url.origin;
}

const pem = (key: { export(o: { type: 'pkcs8'; format: 'pem' }): string | Buffer }): string =>
  key.export({ type: 'pkcs8', format: 'pem' }).toString();

export async function enroll(state: StateDir, options: EnrollOptions): Promise<Identity> {
  if (state.identity() !== undefined) {
    throw new Error('this gateway is already enrolled; use a new state folder to enroll again');
  }
  const url = hubUrl(options.url);
  const hubCa = options.caFile === undefined ? undefined : fs.readFileSync(options.caFile, 'utf8');
  const tlsKey = makeTlsKey();
  const sealing = generateKeyPairSync('x25519');
  const sealingPublic = sealing.publicKey.export({ format: 'jwk' }).x ?? '';
  const answer = enrollResponseSchema.parse(
    await postJson(
      `${url}/gateway/enroll`,
      { token: options.token, csr: makeCsr(tlsKey), sealing_public_key: sealingPublic },
      {
        timeoutMs: 30_000,
        tls: hubCa === undefined ? {} : { ca: [...tls.rootCertificates, hubCa] },
        ...(options.env === undefined ? {} : { env: options.env }),
      },
    ),
  );
  checkCertificate(answer.certificate, tlsKey);
  importSigningPublicKey(answer.command_public_key);
  state.harden();
  state.writePrivate(FILES.tlsKey, pem(tlsKey));
  state.writePrivate(FILES.sealingKey, pem(sealing.privateKey));
  state.write(FILES.certificate, answer.certificate);
  state.write(FILES.chain, answer.chain);
  if (hubCa !== undefined) state.write(FILES.hubCa, hubCa);
  const identity: Identity = {
    gateway_id: answer.gateway_id,
    org_id: answer.org_id,
    hub_url: url,
    command_public_key: answer.command_public_key,
    sealing_public_key: sealingPublic,
    enrolled_at: Date.now(),
  };
  state.write(FILES.identity, JSON.stringify(identity, null, 2));
  return identity;
}

/** The certificate must be for the key this gateway just made. */
function checkCertificate(certificate: string, key: ReturnType<typeof makeTlsKey>): void {
  if (!new X509Certificate(certificate).checkPrivateKey(key)) {
    throw new Error('the certificate from Fivo is not for this gateway key');
  }
}

/** Asks for a new certificate for a new key, authenticated by the current certificate. */
export async function renewCertificate(
  state: StateDir,
  env?: Record<string, string | undefined>,
): Promise<Date> {
  const identity = state.identity();
  if (identity === undefined) throw new Error('this gateway is not enrolled');
  const key = makeTlsKey();
  const answer = renewResponseSchema.parse(
    await postJson(
      `${identity.hub_url}/gateway/renew`,
      { csr: makeCsr(key) },
      { timeoutMs: 30_000, tls: state.tls(), ...(env === undefined ? {} : { env }) },
    ),
  );
  checkCertificate(answer.certificate, key);
  state.writePrivate(FILES.tlsKey, pem(key));
  state.write(FILES.certificate, answer.certificate);
  state.write(FILES.chain, answer.chain);
  return new Date(new X509Certificate(answer.certificate).validTo);
}

/** How long `goodbye` waits for Fivo, in all: the connection, the request and the answer. */
export const GOODBYE_TIMEOUT_MS = 10_000;

/**
 * Tells Fivo that this gateway is being uninstalled (M12 C), authenticated by the current
 * certificate as a renewal is. One try with one time limit over everything; any failure
 * throws. Fivo marks the gateway "Removed from host"; revoking it stays a person's action.
 */
export async function sayGoodbye(
  state: StateDir,
  options: {
    /** True when the state folder (keys, certificate) is deleted too. */
    stateRemoved: boolean;
    env?: Record<string, string | undefined>;
    timeoutMs?: number;
  },
): Promise<void> {
  const identity = state.identity();
  if (identity === undefined) throw new Error('this gateway is not enrolled');
  const timeoutMs = options.timeoutMs ?? GOODBYE_TIMEOUT_MS;
  const body: GoodbyeRequest = { reason: 'uninstall', state_removed: options.stateRemoved };
  const abort = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  // The limit holds whatever the request is waiting on: a proxy, the TLS handshake, the answer.
  const limit = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      abort.abort();
      reject(new Error('the hub did not answer in time'));
    }, timeoutMs);
  });
  const request = postJson(`${identity.hub_url}/gateway/goodbye`, body, {
    timeoutMs,
    tls: state.tls(),
    signal: abort.signal,
    ...(options.env === undefined ? {} : { env: options.env }),
  });
  // An abort after the limit has already rejected must not surface as an unhandled rejection.
  request.catch(() => undefined);
  try {
    goodbyeResponseSchema.parse(await Promise.race([request, limit]));
  } finally {
    clearTimeout(timer);
  }
}
