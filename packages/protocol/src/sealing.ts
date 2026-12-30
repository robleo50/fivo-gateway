/**
 * Engine credentials sealed to one gateway: HPKE (RFC 9180) base mode with DHKEM(X25519,
 * HKDF-SHA256), HKDF-SHA256 and AES-256-GCM. Runs in browsers and in Node (WebCrypto).
 *
 * The organization, gateway and engine ids are bound into the HPKE `info` and the AEAD
 * associated data. Opening with any other id fails, so a sealed blob cannot be replayed onto
 * another engine or another gateway. Fivo stores and relays only the sealed form.
 */
import { Aes256Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core';
import { canonicalJsonBytes, fromBase64Url, toBase64Url } from './canonical';
import type { Sealed } from './messages';

export interface SealBinding {
  orgId: string;
  gatewayId: string;
  engineId: string;
}

export class SealError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SealError';
  }
}

function suite(): CipherSuite {
  return new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
}

function bindingBytes(binding: SealBinding): Uint8Array {
  return canonicalJsonBytes({
    purpose: 'fivo.engine-credentials.v1',
    org_id: binding.orgId,
    gateway_id: binding.gatewayId,
    engine_id: binding.engineId,
  });
}

/**
 * M15: what binds a pending certificate renewal (its new key and certificate, sealed by the
 * gateway to its own sealing key and kept in its state folder). Another purpose string than
 * the engine credentials', and the renewal's id as well: a sealed pair opens only as the
 * pair of that renewal, and never as credentials (nor credentials as a pair).
 */
export interface RenewalSealBinding extends SealBinding {
  renewalId: string;
}

export const CERT_RENEWAL_SEAL_PURPOSE = 'fivo.certificate-renewal.v1';

/**
 * M15 R3: the sealed backup of both certificate stores made before an install, and the
 * journal of an install or rollback. Each has a purpose string of its own beside the same
 * four ids, so neither opens as the other, nor as a pending pair, nor as credentials.
 */
export const CERT_STORE_BACKUP_SEAL_PURPOSE = 'fivo.certificate-store-backup.v1';
export const CERT_INSTALL_JOURNAL_SEAL_PURPOSE = 'fivo.certificate-install-journal.v1';
/**
 * M29 C3b: the gateway's sealed copy of one channel definition, made before
 * `certificate.assign` writes it. A purpose string of its own: it opens as nothing else.
 * `renewalId` of the binding is the assignment's id.
 */
export const CERT_ASSIGN_BACKUP_SEAL_PURPOSE = 'fivo.certificate-assign-backup.v1';

function renewalBindingBytes(
  binding: RenewalSealBinding,
  purpose: string = CERT_RENEWAL_SEAL_PURPOSE,
): Uint8Array {
  return canonicalJsonBytes({
    purpose,
    org_id: binding.orgId,
    gateway_id: binding.gatewayId,
    engine_id: binding.engineId,
    renewal_id: binding.renewalId,
  });
}

function buffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

/** Seals `plaintext` to the gateway's raw 32-byte X25519 public key. */
export function seal(
  recipientPublicKey: Uint8Array,
  binding: SealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  return sealBound(recipientPublicKey, bindingBytes(binding), plaintext);
}

async function sealBound(
  recipientPublicKey: Uint8Array,
  bound: Uint8Array,
  plaintext: Uint8Array,
): Promise<Sealed> {
  if (recipientPublicKey.length !== 32) throw new SealError('an X25519 public key is 32 bytes');
  const hpke = suite();
  const info = buffer(bound);
  const recipientKey = await hpke.kem.importKey('raw', buffer(recipientPublicKey), true);
  const sender = await hpke.createSenderContext({ recipientPublicKey: recipientKey, info });
  const ct = await sender.seal(buffer(plaintext), info);
  return { enc: toBase64Url(new Uint8Array(sender.enc)), ct: toBase64Url(new Uint8Array(ct)) };
}

/** Opens a sealed blob with the gateway's raw 32-byte X25519 private key. Throws SealError. */
export function open(
  recipientPrivateKey: Uint8Array,
  binding: SealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  return openBound(recipientPrivateKey, bindingBytes(binding), sealed);
}

/** Seals a pending renewal pair to the gateway's own raw X25519 public key (M15). */
export function sealRenewalPair(
  recipientPublicKey: Uint8Array,
  binding: RenewalSealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  return sealBound(recipientPublicKey, renewalBindingBytes(binding), plaintext);
}

/** Opens a pending renewal pair. Throws SealError, with one message for every cause. */
export function openRenewalPair(
  recipientPrivateKey: Uint8Array,
  binding: RenewalSealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  return openBound(recipientPrivateKey, renewalBindingBytes(binding), sealed);
}

/** Seals a backup of both certificate stores to the gateway's own key (M15 R3). */
export function sealStoreBackup(
  recipientPublicKey: Uint8Array,
  binding: RenewalSealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  const bound = renewalBindingBytes(binding, CERT_STORE_BACKUP_SEAL_PURPOSE);
  return sealBound(recipientPublicKey, bound, plaintext);
}

/** Opens a store backup. Throws SealError, with one message for every cause. */
export function openStoreBackup(
  recipientPrivateKey: Uint8Array,
  binding: RenewalSealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  const bound = renewalBindingBytes(binding, CERT_STORE_BACKUP_SEAL_PURPOSE);
  return openBound(recipientPrivateKey, bound, sealed);
}

/** Seals the definition copy of an assignment to the gateway's own key (M29 C3b). */
export function sealAssignBackup(
  recipientPublicKey: Uint8Array,
  binding: RenewalSealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  const bound = renewalBindingBytes(binding, CERT_ASSIGN_BACKUP_SEAL_PURPOSE);
  return sealBound(recipientPublicKey, bound, plaintext);
}

/** Opens the definition copy of an assignment. Throws SealError, one message for every cause. */
export function openAssignBackup(
  recipientPrivateKey: Uint8Array,
  binding: RenewalSealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  const bound = renewalBindingBytes(binding, CERT_ASSIGN_BACKUP_SEAL_PURPOSE);
  return openBound(recipientPrivateKey, bound, sealed);
}

/** Seals the journal of an install or rollback to the gateway's own key (M15 R3). */
export function sealInstallJournal(
  recipientPublicKey: Uint8Array,
  binding: RenewalSealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  const bound = renewalBindingBytes(binding, CERT_INSTALL_JOURNAL_SEAL_PURPOSE);
  return sealBound(recipientPublicKey, bound, plaintext);
}

/** Opens an install journal. Throws SealError, with one message for every cause. */
export function openInstallJournal(
  recipientPrivateKey: Uint8Array,
  binding: RenewalSealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  const bound = renewalBindingBytes(binding, CERT_INSTALL_JOURNAL_SEAL_PURPOSE);
  return openBound(recipientPrivateKey, bound, sealed);
}

async function openBound(
  recipientPrivateKey: Uint8Array,
  bound: Uint8Array,
  sealed: Sealed,
): Promise<Uint8Array> {
  try {
    const hpke = suite();
    const info = buffer(bound);
    const recipientKey = await hpke.kem.importKey('raw', buffer(recipientPrivateKey), false);
    const recipient = await hpke.createRecipientContext({
      recipientKey,
      enc: buffer(fromBase64Url(sealed.enc)),
      info,
    });
    return new Uint8Array(await recipient.open(buffer(fromBase64Url(sealed.ct)), info));
  } catch {
    // One message for every cause: the caller learns nothing about why it failed.
    throw new SealError('the sealed blob could not be opened for this engine');
  }
}

export interface EngineCredentials {
  username: string;
  password: string;
  /**
   * M23: the engine address (`https://host:port`) this login was sealed for. When it is
   * there, the gateway sends the login to no other address. A login sealed before M23 has none.
   */
  baseUrl?: string;
  /** M23: the only certificate (SHA-256, `AA:BB:...`) the login may be sent to, when known. */
  certSha256?: string;
}

/**
 * Seals a login. The address and the expected certificate, when given, go inside the sealed
 * text, so nobody who relays it can send it to another server. A gateway built before M23
 * ignores both: the hub checks the gateway feature `sealed_address` first where it matters.
 */
export function sealCredentials(
  recipientPublicKey: Uint8Array,
  binding: SealBinding,
  credentials: EngineCredentials,
): Promise<Sealed> {
  const text = JSON.stringify({
    username: credentials.username,
    password: credentials.password,
    ...(credentials.baseUrl === undefined ? {} : { base_url: credentials.baseUrl }),
    ...(credentials.certSha256 === undefined ? {} : { cert_sha256: credentials.certSha256 }),
  });
  return seal(recipientPublicKey, binding, new TextEncoder().encode(text));
}

export async function openCredentials(
  recipientPrivateKey: Uint8Array,
  binding: SealBinding,
  sealed: Sealed,
): Promise<EngineCredentials> {
  const text = new TextDecoder().decode(await open(recipientPrivateKey, binding, sealed));
  const value = JSON.parse(text) as Record<string, unknown>;
  const { username, password, base_url: baseUrl, cert_sha256: certSha256 } = value;
  if (typeof username !== 'string' || typeof password !== 'string') {
    throw new SealError('the sealed blob does not hold credentials');
  }
  // A lock that is there but unreadable is never treated as no lock.
  if (
    (baseUrl !== undefined && typeof baseUrl !== 'string') ||
    (certSha256 !== undefined && typeof certSha256 !== 'string')
  ) {
    throw new SealError('the sealed blob does not hold credentials');
  }
  return {
    username,
    password,
    ...(baseUrl === undefined ? {} : { baseUrl }),
    ...(certSha256 === undefined ? {} : { certSha256 }),
  };
}

/**
 * M29 C4: the key of a signing request, kept by the gateway until the signed certificate is
 * installed, the request is cancelled or its time comes. A purpose string of its own: it
 * opens as nothing else. `renewalId` of the binding is the request's id.
 */
export const CERT_REQUEST_KEY_SEAL_PURPOSE = 'fivo.certificate-request-key.v1';

export function sealRequestKey(
  recipientPublicKey: Uint8Array,
  binding: RenewalSealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  return sealBound(
    recipientPublicKey,
    renewalBindingBytes(binding, CERT_REQUEST_KEY_SEAL_PURPOSE),
    plaintext,
  );
}

export function openRequestKey(
  recipientPrivateKey: Uint8Array,
  binding: RenewalSealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  return openBound(
    recipientPrivateKey,
    renewalBindingBytes(binding, CERT_REQUEST_KEY_SEAL_PURPOSE),
    sealed,
  );
}

/**
 * M29 C4: a certificate with its private key that a person imports. Sealed in the browser to
 * the gateway's sealing key and opened by that gateway only. A purpose string of its own: it
 * opens as nothing else. `renewalId` of the binding is the import's action id, so the text
 * opens for that one import and for no other.
 */
export const CERT_IMPORT_KEY_SEAL_PURPOSE = 'fivo.certificate-import-key.v1';

export function sealImportedKey(
  recipientPublicKey: Uint8Array,
  binding: RenewalSealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  return sealBound(
    recipientPublicKey,
    renewalBindingBytes(binding, CERT_IMPORT_KEY_SEAL_PURPOSE),
    plaintext,
  );
}

export function openImportedKey(
  recipientPrivateKey: Uint8Array,
  binding: RenewalSealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  return openBound(
    recipientPrivateKey,
    renewalBindingBytes(binding, CERT_IMPORT_KEY_SEAL_PURPOSE),
    sealed,
  );
}

/**
 * M30 L6: the login of a supporting database. A purpose string of its own and the database's
 * id in the place of an engine's: it opens as nothing else, and nothing else opens as it.
 */
export const SUPPORTING_LOGIN_SEAL_PURPOSE = 'fivo.supporting-database-login.v1';

export interface SupportingLoginBinding {
  orgId: string;
  gatewayId: string;
  databaseId: string;
}

const supportingBindingBytes = (binding: SupportingLoginBinding): Uint8Array =>
  canonicalJsonBytes({
    purpose: SUPPORTING_LOGIN_SEAL_PURPOSE,
    org_id: binding.orgId,
    gateway_id: binding.gatewayId,
    database_id: binding.databaseId,
  });

export function sealSupportingLogin(
  recipientPublicKey: Uint8Array,
  binding: SupportingLoginBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  return sealBound(recipientPublicKey, supportingBindingBytes(binding), plaintext);
}

export function openSupportingLogin(
  recipientPrivateKey: Uint8Array,
  binding: SupportingLoginBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  return openBound(recipientPrivateKey, supportingBindingBytes(binding), sealed);
}
