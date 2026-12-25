/**
 * M29 C4 (openspec/changes/m29-ca-signed-by-hand): CA-signed certificates by hand, for
 * people only. The contracts of the commands, their one answer, the record a person reads
 * and the bodies of the routes.
 *
 * All seven kinds the record knows (0144) run: a signing request, its cancelling, the
 * install of its signed certificate, the import of a certificate with its private key, the
 * import of a trusted certificate (no key), a removal and its undo.
 *
 * Nothing here has a field for a private key in clear. A signing request and a certificate
 * are public data; the key of a request is made and kept on the gateway and never leaves it.
 * The key of an import passes Fivo only as `sealed`: text the browser sealed to the
 * gateway's own key for one organization, gateway, engine and action (sealing.ts), which
 * only that gateway opens. Its open form (KeyedImportPayloadSchema) exists in the browser
 * that seals it and in the gateway that opens it, and nowhere else.
 */
import { z } from 'zod';
import {
  CERT_CREATE_ALIAS,
  CERT_CREATE_ANSWER_CODES,
  CERT_CREATE_DNS_NAME,
  CERT_CREATE_DNS_NAMES_MAX,
  CERT_CREATE_KEY_KINDS,
  CERT_CREATE_NAME,
} from './certificate-create';
import { gatewayFeatureMinimum } from './gateway-labels';
import { sealedSchema } from './messages';

/** Every kind of the record (0144). The command's tool is `certificate.<kind>`. */
export const CERT_HAND_KINDS = [
  'request',
  'cancel_request',
  'install_signed',
  'import_keyed',
  'import_trusted',
  'remove',
  'undo_remove',
] as const;
export type CertHandKind = (typeof CERT_HAND_KINDS)[number];

/** The kinds this release runs. */
export const CERT_HAND_KINDS_BUILT = [
  'request',
  'cancel_request',
  'install_signed',
  'import_keyed',
  'import_trusted',
  'remove',
  'undo_remove',
] as const;
export type CertHandKindBuilt = (typeof CERT_HAND_KINDS_BUILT)[number];

export const CERT_HAND_TOOLS = {
  request: 'certificate.request',
  cancelRequest: 'certificate.cancel_request',
  installSigned: 'certificate.install_signed',
  importKeyed: 'certificate.import_keyed',
  importTrusted: 'certificate.import_trusted',
  remove: 'certificate.remove',
  undoRemove: 'certificate.undo_remove',
} as const;
export type CertHandTool = (typeof CERT_HAND_TOOLS)[keyof typeof CERT_HAND_TOOLS];

export const certHandTool = (kind: CertHandKind): string => `certificate.${kind}`;
export const isCertHandTool = (tool: string): tool is CertHandTool =>
  (Object.values(CERT_HAND_TOOLS) as string[]).includes(tool);

/** The install writes the store: the deadline of a creation. The others are short. */
export const CERT_HAND_DEADLINE_SECONDS: Record<CertHandKindBuilt, number> = {
  request: 300,
  cancel_request: 300,
  install_signed: 1800,
  import_keyed: 1800,
  import_trusted: 1800,
  remove: 1800,
  undo_remove: 1800,
};
/** The first gateway release that runs these commands: gateway-v0.1.44, the M29 gate of C4. */
export const CERT_HAND_GATEWAY_MINIMUM: string = gatewayFeatureMinimum('cert_by_hand');
/** An open signing request ends this many days after it was asked for. */
export const CERT_HAND_REQUEST_DAYS = 30;
/** The gateway never keeps a request's key longer than this, whatever a command says. */
export const CERT_HAND_REQUEST_MAX_DAYS = 31;
/** The signed certificate and its chain, as text: at most this many characters and blocks. */
export const CERT_HAND_UPLOAD_MAX_CHARS = 48_000;
export const CERT_HAND_UPLOAD_MAX_CERTIFICATES = 8;

/** The issuer's name as shown: at most this many characters, no control characters. */
export const CERT_HAND_ISSUER_MAX = 200;

const Id = z.string().uuid();
const IsoTime = z.string().datetime();
const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);
const DnsName = z.string().max(253).regex(CERT_CREATE_DNS_NAME);

/**
 * One to eight certificate blocks and nothing else: no other block (a key among them), no
 * text between or around them. Built from its parts: no source file holds a PEM header.
 */
const DASHES = '-'.repeat(5);
const BLOCK = `${DASHES}BEGIN CERTIFICATE${DASHES}[A-Za-z0-9+/=\\r\\n]{64,16000}${DASHES}END CERTIFICATE${DASHES}`;
export const CERT_HAND_UPLOAD = new RegExp(
  `^\\s*(?:${BLOCK}\\s*){1,${CERT_HAND_UPLOAD_MAX_CERTIFICATES}}$`,
);
const CertificateText = z.string().max(CERT_HAND_UPLOAD_MAX_CHARS).regex(CERT_HAND_UPLOAD);
/** Exactly one certificate block and nothing else: a trusted certificate. */
export const CERT_HAND_ONE = new RegExp(`^\\s*${BLOCK}\\s*$`);
const OneCertificate = z.string().max(CERT_HAND_UPLOAD_MAX_CHARS).regex(CERT_HAND_ONE);
export const CERT_HAND_STORES = ['local', 'trusted'] as const;
export type CertHandStore = (typeof CERT_HAND_STORES)[number];

/** What a signing request names. The same fields are the row's and the command's. */
export const CertRequestFieldsSchema = z.strictObject({
  alias: z.string().regex(CERT_CREATE_ALIAS),
  common_name: z.string().regex(CERT_CREATE_NAME),
  dns_names: z
    .array(DnsName)
    .max(CERT_CREATE_DNS_NAMES_MAX)
    .refine((names) => new Set(names).size === names.length, { message: 'dns_names' }),
  organization_name: z.string().regex(CERT_CREATE_NAME).nullable(),
  key_kind: z.enum(CERT_CREATE_KEY_KINDS),
});
export type CertRequestFields = z.infer<typeof CertRequestFieldsSchema>;

/** `certificate.request`: the gateway makes the key and the request, and keeps the key. */
export const CertRequestArgsSchema = CertRequestFieldsSchema.extend({
  action_id: Id,
  /** A UTC time: the gateway deletes the kept key then, with no word from Fivo. */
  keep_until: IsoTime,
});
export type CertRequestArgs = z.infer<typeof CertRequestArgsSchema>;

/** `certificate.cancel_request`: the gateway deletes the kept key of that request. */
export const CertCancelRequestArgsSchema = z.strictObject({
  action_id: Id,
  request_id: Id,
  alias: z.string().regex(CERT_CREATE_ALIAS),
});
export type CertCancelRequestArgs = z.infer<typeof CertCancelRequestArgsSchema>;

/**
 * `certificate.install_signed`: the signed certificate, first, and its chain. Public data.
 * The gateway installs it with the kept key of `request_id` only if the certificate's
 * public key is that key's.
 */
export const CertInstallSignedArgsSchema = z.strictObject({
  action_id: Id,
  request_id: Id,
  alias: z.string().regex(CERT_CREATE_ALIAS),
  public_key_sha256: Fingerprint,
  certificate_pem: CertificateText,
});
export type CertInstallSignedArgs = z.infer<typeof CertInstallSignedArgsSchema>;

/**
 * `certificate.import_trusted`: one certificate without a key, as one new entry of the
 * trusted store. Public data.
 */
export const CertImportTrustedArgsSchema = z.strictObject({
  action_id: Id,
  alias: z.string().regex(CERT_CREATE_ALIAS),
  certificate_pem: OneCertificate,
});
export type CertImportTrustedArgs = z.infer<typeof CertImportTrustedArgsSchema>;

/** What a person imports with its key: PEM text, or one PKCS#12 file with its password. */
export const CERT_KEYED_FORMATS = ['pem', 'pkcs12'] as const;
export type CertKeyedFormat = (typeof CERT_KEYED_FORMATS)[number];
/** The largest PKCS#12 file and the longest key text and password the browser seals. */
export const CERT_KEYED_FILE_MAX_BYTES = 65_536;
export const CERT_KEYED_KEY_MAX_CHARS = 16_000;
export const CERT_KEYED_PASSWORD_MAX_CHARS = 1024;
/** The sealed text of an import: at most this many characters of base64url. */
export const CERT_KEYED_SEALED_MAX_CHARS = 200_000;

const SealedImport = sealedSchema.refine(
  (sealed) => sealed.enc.length <= 64 && sealed.ct.length <= CERT_KEYED_SEALED_MAX_CHARS,
  { message: 'sealed' },
);

/**
 * `certificate.import_keyed`: one certificate with its private key, as one new entry of the
 * local store. The command's row holds `alias` and `format` only; `sealed` is put into the
 * frame by the hub from the action's row at the moment it is sent, and is deleted from Fivo
 * when the action ends. The gateway opens it bound to its organization, itself, the engine
 * and `action_id`.
 */
export const CertImportKeyedArgsSchema = z.strictObject({
  action_id: Id,
  alias: z.string().regex(CERT_CREATE_ALIAS),
  format: z.enum(CERT_KEYED_FORMATS),
  sealed: SealedImport,
});
export type CertImportKeyedArgs = z.infer<typeof CertImportKeyedArgsSchema>;

/**
 * What the sealed text of an import holds, open: in the browser that seals it and in the
 * gateway that opens it, never anywhere between. `pem`: the certificate (and its chain) and
 * the key as text, with the key's password when the key text is encrypted. `pkcs12`: the
 * file's bytes in base64 and its password.
 */
export const KeyedImportPayloadSchema = z.discriminatedUnion('format', [
  z.strictObject({
    v: z.literal(1),
    format: z.literal('pem'),
    certificate_pem: z.string().min(1).max(CERT_HAND_UPLOAD_MAX_CHARS),
    key_pem: z.string().min(1).max(CERT_KEYED_KEY_MAX_CHARS),
    password: z.string().max(CERT_KEYED_PASSWORD_MAX_CHARS).nullable(),
  }),
  z.strictObject({
    v: z.literal(1),
    format: z.literal('pkcs12'),
    file_b64: z
      .string()
      .min(1)
      .max(Math.ceil(CERT_KEYED_FILE_MAX_BYTES / 3) * 4)
      .regex(/^[A-Za-z0-9+/]+={0,2}$/),
    password: z.string().max(CERT_KEYED_PASSWORD_MAX_CHARS),
  }),
]);
export type KeyedImportPayload = z.infer<typeof KeyedImportPayloadSchema>;

/**
 * True when a request body holds what must never reach Fivo in clear: the marker of a PEM
 * private key in any text, or a field named as a key or a password at any depth. The api
 * refuses such a body before anything is read from it (`key_in_clear`). Built from its
 * parts: no source file holds a PEM header.
 */
const KEY_MARKER = new RegExp(`${DASHES}BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY${DASHES}`);
const CLEAR_FIELD =
  /^(?:key|keypem|key_pem|privatekey|private_key|password|passphrase|pin|pkcs12|pfx|file|fileb64|file_b64)$/i;
export function holdsClearKey(value: unknown, depth = 0): boolean {
  if (typeof value === 'string') return KEY_MARKER.test(value);
  if (value === null || typeof value !== 'object') return false;
  // Deeper than any body of these routes: refused rather than not looked at.
  if (depth > 8) return true;
  if (Array.isArray(value)) return value.some((one) => holdsClearKey(one, depth + 1));
  return Object.entries(value).some(
    ([name, one]) => CLEAR_FIELD.test(name) || holdsClearKey(one, depth + 1),
  );
}

/**
 * `certificate.remove`: one entry of one store goes, and only while it holds exactly the
 * certificate named here and the live engine names no channel that uses it.
 */
export const CertRemoveArgsSchema = z.strictObject({
  action_id: Id,
  alias: z.string().min(1).max(255),
  store: z.enum(CERT_HAND_STORES),
  fingerprint_sha256: Fingerprint,
});
export type CertRemoveArgs = z.infer<typeof CertRemoveArgsSchema>;

/**
 * `certificate.undo_remove`: the entry a removal took out is put back from that removal's
 * sealed backup on the gateway, and only while the store has nothing at that alias.
 */
export const CertUndoRemoveArgsSchema = CertRemoveArgsSchema.extend({ remove_id: Id });
export type CertUndoRemoveArgs = z.infer<typeof CertUndoRemoveArgsSchema>;

export const CERT_HAND_ANSWER_STATUSES = [
  'done',
  'failed',
  'rolled_back',
  'rollback_failed',
] as const;
export type CertHandAnswerStatus = (typeof CERT_HAND_ANSWER_STATUSES)[number];

export const CERT_HAND_STEP_CODES = [
  'precheck',
  /** The uploaded certificate against the kept key, the clock and its own chain. */
  'check_upload',
  'backup',
  'reread',
  'build',
  'write',
  'readback',
  'rollback',
] as const;
export type CertHandStepCode = (typeof CERT_HAND_STEP_CODES)[number];

/** The reason codes of an answer: a fixed list, never free text, never a parser's words. */
export const CERT_HAND_ANSWER_CODES = [
  ...CERT_CREATE_ANSWER_CODES,
  /** A request with this id has a kept key already: a second key is never made. */
  'request_exists',
  /** The gateway holds no key for this request (cancelled, ended, or never made here). */
  'request_missing',
  /** A file is there and does not open as this request's key on this gateway. */
  'request_unreadable',
  'seal_failed',
  /** The upload is no list of one to eight certificates the gateway can read. */
  'upload_unreadable',
  /** The certificate's public key is not the key kept for this request. */
  'key_mismatch',
  'certificate_not_yet_valid',
  'certificate_expired',
  /** A certificate of the chain is not signed by the next one, is no CA or is not valid now. */
  'chain_broken',
  /**
   * After the write another entry of the store was not as it was before: the store was put
   * back from the backup.
   */
  'other_entry_changed',
  'engine_not_ready',
  'engine_error',
  /** The live engine names a channel that uses the entry: nothing is removed. */
  'in_use',
  /** The gateway cannot tell from the live engine whether a channel uses the entry. */
  'in_use_unknown',
  /** The store has no entry at this alias (any more). */
  'alias_missing',
  // An import with a key: each is decided before anything is written.
  /** The sealed text does not open on this gateway for this engine and this action. */
  'seal_unreadable',
  /** What was sealed is no certificate with one private key that can be read. */
  'import_unreadable',
  /** The password does not open the file or the key. */
  'wrong_password',
  /** The PKCS#12 file holds more than one private key: which one is meant is not guessed. */
  'pkcs12_many_keys',
  /** The file or the key is protected with a cipher the gateway does not read. */
  'cipher_unsupported',
  /** The key is of a type or size that is not allowed (RSA 2048 to 4096 bits, EC P-256). */
  'key_not_allowed',
] as const;
export type CertHandAnswerCode = (typeof CERT_HAND_ANSWER_CODES)[number];

/**
 * The `data` of every answer. Strict. `request` is there once a request was made: its text
 * and the SHA-256 of its public key, both public. `certificate` once one was checked:
 * public facts. The frame is `ok` only for `done`; otherwise `failed` with `reason` equal to
 * `reason_code`; `refused` without data when the gateway did nothing at all.
 */
export const CertHandAnswerSchema = z
  .strictObject({
    status: z.enum(CERT_HAND_ANSWER_STATUSES),
    reason_code: z.enum(CERT_HAND_ANSWER_CODES).nullable(),
    steps: z
      .array(
        z.strictObject({
          code: z.enum(CERT_HAND_STEP_CODES),
          at: IsoTime,
          outcome: z.enum(['ok', 'failed']),
        }),
      )
      .max(20),
    request: z
      .strictObject({
        csr_pem: z
          .string()
          .max(16_000)
          .regex(
            /^-{5}BEGIN CERTIFICATE REQUEST-{5}[A-Za-z0-9+/=\r\n]+-{5}END CERTIFICATE REQUEST-{5}\n?$/,
          ),
        public_key_sha256: Fingerprint,
        key_algorithm: z.enum(['rsa', 'ec']),
        key_size: z.number().int().min(256).max(4096),
      })
      .nullable(),
    certificate: z
      .strictObject({
        fingerprint_sha256: Fingerprint,
        not_before: IsoTime,
        not_after: IsoTime,
        /** How many certificates of the chain were checked. Only the first is stored. */
        chain_length: z.number().int().min(0).max(CERT_HAND_UPLOAD_MAX_CERTIFICATES),
        /**
         * Who issued the stored certificate, as its own issuer field names them (public), and
         * whether that is the certificate itself. The store holds no certificate of an issuer
         * that is another: a partner may need it from the person.
         */
        issuer_name: z.string().max(CERT_HAND_ISSUER_MAX).nullable(),
        self_issued: z.boolean(),
      })
      .nullable(),
  })
  .refine((value) => (value.status === 'done') === (value.reason_code === null), {
    message: 'reason_code',
  });
export type CertHandAnswer = z.infer<typeof CertHandAnswerSchema>;

// ---------------------------------------------------------------------------------------
// The record, for people
// ---------------------------------------------------------------------------------------

export const CERT_HAND_STATUSES = [
  'approved',
  'running',
  'done',
  'failed',
  'rolled_back',
  'rollback_failed',
] as const;
export type CertHandStatus = (typeof CERT_HAND_STATUSES)[number];

export const CERT_REQUEST_STATES = ['open', 'installed', 'cancelled', 'expired'] as const;
export type CertRequestState = (typeof CERT_REQUEST_STATES)[number];

/** Why an action cannot start: one fixed code each, with the sentence a person reads. */
export const CERT_HAND_REFUSALS = {
  invalid_input: 'The fields are not valid.',
  engine_retired: 'This engine is retired.',
  controls_disabled: 'Channel controls are off for this engine.',
  plugin_missing: 'The certificate plugin of this engine was not found.',
  gateway_too_old: 'The gateway of this engine runs a release that cannot do this yet.',
  gateway_offline: 'The gateway is offline.',
  alias_exists: 'A certificate with this alias is already in the engine’s store.',
  request_open: 'A signing request with this alias is already open on this engine.',
  action_open: 'Another certificate action is under way on this engine.',
  install_running: 'A certificate is being installed on this engine.',
  rollback_running: 'A roll back is under way on this engine.',
  gateway_updating: 'The gateway of this engine is being updated.',
  wrong_state: 'This signing request is no longer open.',
  request_expired: 'This signing request has ended. Make a new one.',
  upload_unreadable: 'The upload is not a list of one to eight PEM certificates.',
  certificate_unreadable: 'The upload is not one PEM certificate.',
  not_found: 'This certificate is not in the engine’s store, as far as Fivo knows.',
  in_use: 'A channel uses this certificate. Assign another one to its connectors first.',
  work_open: 'A renewal, an assignment or a new certificate is under way on this engine.',
  undo_unavailable: 'This removal cannot be undone (any more).',
  key_in_clear:
    'The request held a private key or a password that was not sealed. Nothing was stored.',
} as const;
export type CertHandRefusal = keyof typeof CERT_HAND_REFUSALS;

/** The hub's own reason codes of a row, beside the gateway's. */
export const CERT_HAND_HUB_CODES = [
  'command_not_sent',
  'refused_by_gateway',
  'result_unknown',
] as const;

/** One audit action per moment of an action; the kind is a parameter, never free text. */
export const CERT_HAND_AUDIT_ACTIONS = {
  started: 'certificate.hand_started',
  done: 'certificate.hand_done',
  failed: 'certificate.hand_failed',
  rolledBack: 'certificate.hand_rolled_back',
  rollbackFailed: 'certificate.hand_rollback_failed',
  resultIgnored: 'certificate.hand_result_ignored',
  requestExpired: 'certificate.hand_request_expired',
} as const;

export const certHandOutcomeAction = (status: CertHandAnswerStatus): string =>
  status === 'done'
    ? CERT_HAND_AUDIT_ACTIONS.done
    : status === 'failed'
      ? CERT_HAND_AUDIT_ACTIONS.failed
      : status === 'rolled_back'
        ? CERT_HAND_AUDIT_ACTIONS.rolledBack
        : CERT_HAND_AUDIT_ACTIONS.rollbackFailed;

const ReasonCode = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);

/** An action as a person reads it. No field for a key, a request's text or a file. */
export const CertHandActionSchema = z.strictObject({
  id: Id,
  engineId: Id,
  engineName: z.string().nullable(),
  kind: z.enum(CERT_HAND_KINDS),
  alias: z.string(),
  status: z.enum(CERT_HAND_STATUSES),
  reasonCode: ReasonCode.nullable(),
  /** The request this action follows; null for a request itself. */
  requestId: Id.nullable(),
  requestedBy: z.strictObject({ id: Id, name: z.string().nullable() }),
  /** Of a request: what it names, where it stands, and when it ends. */
  commonName: z.string().nullable(),
  dnsNames: z.array(z.string()),
  keyKind: z.enum(CERT_CREATE_KEY_KINDS).nullable(),
  requestState: z.enum(CERT_REQUEST_STATES).nullable(),
  publicKeySha256: Fingerprint.nullable(),
  expiresAt: IsoTime.nullable(),
  /** Of an install: the certificate. */
  fingerprintSha256: Fingerprint.nullable(),
  notBefore: IsoTime.nullable(),
  notAfter: IsoTime.nullable(),
  createdAt: IsoTime,
  finishedAt: IsoTime.nullable(),
  /** Of an import or a removal: the store. */
  store: z.enum(CERT_HAND_STORES).nullable(),
  /**
   * Of an install that is done, when the engine's store does not hold the certificate of the
   * issuer: the issuer's name and how many intermediate certificates the upload held (they
   * were checked and not stored). Null when the certificate issued itself.
   */
  chainNote: z
    .strictObject({
      issuerName: z.string().max(CERT_HAND_ISSUER_MAX).nullable(),
      intermediatesGiven: z.number().int().min(0).max(CERT_HAND_UPLOAD_MAX_CERTIFICATES),
    })
    .nullable(),
  /** True when the reader may cancel this request or upload its certificate. */
  mayAct: z.boolean(),
  /** True for a removal that is done, not undone yet, when the reader may undo it. */
  mayUndo: z.boolean(),
});
export type CertHandAction = z.infer<typeof CertHandActionSchema>;

export const CERT_HAND_ENGINE_REFUSALS = [
  'engine_retired',
  'controls_disabled',
  'plugin_missing',
  'gateway_too_old',
  'gateway_offline',
] as const;
export type CertHandEngineRefusal = (typeof CERT_HAND_ENGINE_REFUSALS)[number];

export const CertHandEngineSchema = z.strictObject({
  id: Id,
  name: z.string(),
  /** True when the reader is an admin at organization or operator level. */
  mayAct: z.boolean(),
  /** Why no action can start on this engine now; null when one can. */
  refusal: z.enum(CERT_HAND_ENGINE_REFUSALS).nullable(),
});
export type CertHandEngine = z.infer<typeof CertHandEngineSchema>;

export const OrgCertHandActionsResponseSchema = z.strictObject({
  actions: z.array(CertHandActionSchema).max(200),
  engines: z.array(CertHandEngineSchema),
});
export type OrgCertHandActionsResponse = z.infer<typeof OrgCertHandActionsResponseSchema>;

export const CertHandActionResponseSchema = z.strictObject({ action: CertHandActionSchema });
export type CertHandActionResponse = z.infer<typeof CertHandActionResponseSchema>;

export const CertHandEngineParamsSchema = z.object({ orgId: Id, engineId: Id });
export const CertHandRequestParamsSchema = z.object({ orgId: Id, engineId: Id, requestId: Id });
export const CertHandRemovalParamsSchema = z.object({ orgId: Id, engineId: Id, actionId: Id });

/**
 * POST .../keyed-certificates/prepare: what the browser needs to seal a key for this engine's
 * gateway and this one import. `actionId` is the id the import will have: the seal is bound
 * to it.
 */
export const PrepareKeyedImportResponseSchema = z.strictObject({
  actionId: Id,
  orgId: Id,
  gatewayId: Id,
  engineId: Id,
  /** The gateway's sealing key, public half: base64url of 32 bytes. */
  sealingPublicKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
});
export type PrepareKeyedImportResponse = z.infer<typeof PrepareKeyedImportResponseSchema>;

/**
 * POST .../keyed-certificates. No field for a key, a file or a password: only `sealed`, the
 * text the browser sealed to the gateway's key.
 */
export const ImportKeyedCertificateSchema = z.strictObject({
  actionId: Id,
  alias: z.string(),
  format: z.enum(CERT_KEYED_FORMATS),
  sealed: SealedImport,
});
export type ImportKeyedCertificate = z.infer<typeof ImportKeyedCertificateSchema>;

/** POST .../trusted-certificates. Checked in the domain: a fixed code. */
export const ImportTrustedCertificateSchema = z.strictObject({
  alias: z.string(),
  certificatePem: z.string().max(CERT_HAND_UPLOAD_MAX_CHARS * 2),
});
export type ImportTrustedCertificate = z.infer<typeof ImportTrustedCertificateSchema>;

/**
 * POST .../certificate-removals. The certificate as Fivo lists it, and the fingerprint the
 * person saw: a certificate that changed under the same alias since is not removed.
 */
export const RemoveCertificateSchema = z.strictObject({
  certificateId: Id,
  fingerprintSha256: Fingerprint,
});
export type RemoveCertificate = z.infer<typeof RemoveCertificateSchema>;

/** POST .../certificate-requests */
export const CreateSigningRequestSchema = z.strictObject({
  alias: z.string(),
  commonName: z.string(),
  dnsNames: z.array(z.string()).max(CERT_CREATE_DNS_NAMES_MAX),
  organizationName: z.string().nullable(),
  keyKind: z.enum(CERT_CREATE_KEY_KINDS),
});
export type CreateSigningRequest = z.infer<typeof CreateSigningRequestSchema>;

/** POST .../certificate-requests/:requestId/certificate. Checked in the domain: a fixed code. */
export const UploadSignedCertificateSchema = z.strictObject({
  certificatePem: z.string().max(CERT_HAND_UPLOAD_MAX_CHARS * 2),
});
export type UploadSignedCertificate = z.infer<typeof UploadSignedCertificateSchema>;
