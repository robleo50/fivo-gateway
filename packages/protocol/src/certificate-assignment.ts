/**
 * M16: an agent points one connector at a certificate of the engine's certificate plugin
 * (openspec/changes/m16-assign-certificate; D-140, D-141). Agents only, tier 3, hard-confirmed,
 * backup first, on the existing command `channel.update`.
 *
 * The contract is engine-neutral: a server certificate, a client certificate, trusted
 * certificates and two checks. The plugin's own property names live in
 * packages/engine-connector (tls-settings.ts) and nowhere else.
 *
 * Nothing here is a secret: aliases and SHA-256 fingerprints only. No key and no PEM body is
 * part of any schema below.
 */
import { z } from 'zod';

export const ASSIGN_CERTIFICATE_TOOL = 'fivo_assign_certificate';

export const ASSIGN_LIMITS = {
  /** Trusted certificates in one call. */
  maxTrusted: 10,
  /** An alias that is shown to a person, in characters. */
  maxAliasChars: 100,
  /** The connector's number (Mirth's metaDataId). */
  maxMetaDataId: 2_147_483_647,
} as const;

/**
 * An alias a person can be shown: it starts with a letter or digit and holds letters,
 * digits, spaces and `. _ @ # + ( ) * = / -` only, at most 100 characters, no space at the
 * end. No comma, semicolon, colon or quote, so an alias cannot pass for other words of an
 * approval's summary. The caller also refuses one that looks like a secret.
 */
export const PLAIN_ALIAS = /^[A-Za-z0-9](?:[A-Za-z0-9 ._@#+()*=/-]{0,98}[A-Za-z0-9._@#+()*=/-])?$/;
export const isPlainAlias = (alias: string): boolean =>
  alias.length <= ASSIGN_LIMITS.maxAliasChars && PLAIN_ALIAS.test(alias);

const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
const metaDataId = z.number().int().min(0).max(ASSIGN_LIMITS.maxMetaDataId);

/** A certificate named by alias and fingerprint: the alias alone could hold another one. */
export const certificateRefSchema = z.strictObject({
  alias: z.string().min(1).max(255).describe('The alias, exactly as fivo_list_certificates.'),
  fingerprint: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/)
    .describe('fingerprint_sha256 of that certificate: 64 hex characters.'),
});
export type CertificateRef = z.infer<typeof certificateRefSchema>;

/** The tool's input. Strict: any other field is refused. */
export const assignCertificateInputSchema = z.strictObject({
  engineId: uuid.describe('The engine (fivo_list_engines).'),
  organizationId: uuid
    .optional()
    .describe('Optional: left out, it is the organization of the token. No other is allowed.'),
  channelRowId: uuid.describe('Fivo’s channel row id (fivo_list_channels), never a name.'),
  metaDataId: metaDataId.describe(
    'The connector’s number as fivo_get_channel gives it: 0 is the source.',
  ),
  reason: z
    .string()
    .min(1)
    .max(200)
    .describe(
      'Why, 1 to 200 characters, required, stored in the audit trail. Never patient data ' +
        'or a secret.',
    ),
  approvalId: uuid
    .optional()
    .describe('The approval a person approved in the Fivo app, from the first call.'),
  serverCertificate: certificateRefSchema
    .optional()
    .describe(
      'For a connector that acts as a server: the certificate it presents. Store local, with ' +
        'its private key.',
    ),
  clientCertificate: certificateRefSchema
    .optional()
    .describe(
      'For a connector that acts as a client: the certificate it presents to the partner. ' +
        'Store local, with its private key.',
    ),
  trustedCertificates: z
    .array(certificateRefSchema)
    .min(1)
    .max(ASSIGN_LIMITS.maxTrusted)
    .optional()
    .describe(
      'For a client: 1 to 10 certificates of the trusted store. Replaces the whole list the ' +
        'connector trusts.',
    ),
  trustSystemCertificates: z
    .boolean()
    .optional()
    .describe(
      'For a client, only together with trustedCertificates: true also trusts the public ' +
        'certificate authorities of the engine’s Java; false trusts only the list.',
    ),
  selfSignedChecksOff: z
    .literal(true)
    .optional()
    .describe(
      'For a client: true turns the revocation checks (CRL and OCSP) off. Taken only when ' +
        'every trusted certificate is self-signed and the public authorities are not trusted.',
    ),
  hostnameCheckOff: z
    .literal(true)
    .optional()
    .describe(
      'For a client: true stops comparing the host name with the certificate. Taken only ' +
        'under the same rule as selfSignedChecksOff.',
    ),
});
export type AssignCertificateInput = z.infer<typeof assignCertificateInputSchema>;

/**
 * The second form of the sealed payload of `channel.update` (the first is `{ edits }`): what
 * the hub writes into one connector's TLS settings at dispatch. Aliases only: the
 * fingerprints were checked against the engine's stores before the command was issued.
 */
export const tlsAssignmentSchema = z.strictObject({
  metaDataId,
  serverCertificate: z.string().min(1).max(ASSIGN_LIMITS.maxAliasChars).optional(),
  clientCertificate: z.string().min(1).max(ASSIGN_LIMITS.maxAliasChars).optional(),
  trustedCertificates: z
    .array(z.string().min(1).max(ASSIGN_LIMITS.maxAliasChars))
    .min(1)
    .max(ASSIGN_LIMITS.maxTrusted)
    .optional(),
  trustSystemCertificates: z.boolean().optional(),
  revocationChecksOff: z.literal(true).optional(),
  hostnameCheckOff: z.literal(true).optional(),
});
export type TlsAssignment = z.infer<typeof tlsAssignmentSchema>;

/** `{ tls }`, strict: the sealed payload of an assignment. */
export const tlsPayloadSchema = z.strictObject({ tls: tlsAssignmentSchema });

/** The assignment of a call's input: its aliases and options, in the payload's shape. */
export function tlsAssignmentOf(
  input: Pick<
    AssignCertificateInput,
    | 'metaDataId'
    | 'serverCertificate'
    | 'clientCertificate'
    | 'trustedCertificates'
    | 'trustSystemCertificates'
    | 'selfSignedChecksOff'
    | 'hostnameCheckOff'
  >,
): TlsAssignment {
  return {
    metaDataId: input.metaDataId,
    ...(input.serverCertificate === undefined
      ? {}
      : { serverCertificate: input.serverCertificate.alias }),
    ...(input.clientCertificate === undefined
      ? {}
      : { clientCertificate: input.clientCertificate.alias }),
    ...(input.trustedCertificates === undefined
      ? {}
      : { trustedCertificates: input.trustedCertificates.map((c) => c.alias) }),
    ...(input.trustSystemCertificates === undefined
      ? {}
      : { trustSystemCertificates: input.trustSystemCertificates }),
    ...(input.selfSignedChecksOff === true ? { revocationChecksOff: true as const } : {}),
    ...(input.hostnameCheckOff === true ? { hostnameCheckOff: true as const } : {}),
  };
}

/**
 * The canonical text of an assignment: fixed key order, the trusted aliases in the order
 * given (the engine keeps their order). It is what is sealed into the command's row.
 */
export function canonicalTlsAssignment(tls: TlsAssignment): string {
  return JSON.stringify({
    tls: {
      metaDataId: tls.metaDataId,
      ...(tls.serverCertificate === undefined ? {} : { serverCertificate: tls.serverCertificate }),
      ...(tls.clientCertificate === undefined ? {} : { clientCertificate: tls.clientCertificate }),
      ...(tls.trustedCertificates === undefined
        ? {}
        : { trustedCertificates: [...tls.trustedCertificates] }),
      ...(tls.trustSystemCertificates === undefined
        ? {}
        : { trustSystemCertificates: tls.trustSystemCertificates }),
      ...(tls.revocationChecksOff === true ? { revocationChecksOff: true } : {}),
      ...(tls.hostnameCheckOff === true ? { hostnameCheckOff: true } : {}),
    },
  });
}

/**
 * Why an assignment is refused. One fixed code and one sentence each; no sentence carries
 * text of an engine or any part of a definition.
 */
export const ASSIGN_REFUSALS = {
  assignment_incomplete:
    'Name at least one of serverCertificate, clientCertificate, trustedCertificates, ' +
    'selfSignedChecksOff or hostnameCheckOff; trustSystemCertificates needs ' +
    'trustedCertificates, and no certificate may be named twice in the list.',
  alias_not_usable:
    'An alias cannot be shown to a person: it must be plain text of at most 100 characters ' +
    '(letters, digits, spaces and . _ @ # + ( ) * = / -) that does not look like a secret. ' +
    'A person must rename the certificate in the engine first.',
  /** M30 L1: the alias as an agent read it holds a hidden-text marker. */
  alias_hidden:
    'A named alias holds hidden text ([[hidden:...]]): Fivo hides part of this certificate’s ' +
    'alias from an agent, so an agent cannot name it and Fivo never matches a certificate by a ' +
    'hidden alias. A person assigns this certificate in the engine, or renames it there ' +
    'first. Nothing was asked of a person and nothing was changed.',
  certificate_work_open:
    'A certificate install, roll back or gateway update is open on this engine; try again ' +
    'when it has ended.',
  certificates_not_read:
    'The engine’s certificate stores could not be read through the gateway now; nothing was ' +
    'asked of a person and nothing was changed. Try again.',
  plugin_missing: 'The engine has no certificate plugin that answers; nothing can be assigned.',
  certificate_not_found:
    'A named alias is not in the store it must be in (local for a certificate the connector ' +
    'presents, trusted for one it trusts). Read fivo_list_certificates again.',
  fingerprint_mismatch:
    'A named alias holds a certificate with another fingerprint. Read ' +
    'fivo_list_certificates again.',
  no_private_key:
    'A certificate the connector is to present has no private key in the engine’s local store.',
  ca_signed_by_person:
    'A certificate the connector is to present is not self-signed. A certificate signed by a ' +
    'certificate authority is assigned by a person in the Fivo app (Certificates), not by an ' +
    'agent; nothing was asked of a person and nothing was changed.',
  certificate_expired: 'A named certificate has expired.',
  certificate_not_yet_valid: 'A named certificate is not valid yet.',
  connector_not_found: 'The channel has no connector with that metaDataId.',
  connector_not_supported:
    'The certificate plugin does not support this connector: only HTTP, TCP and Web Service ' +
    'listeners and senders.',
  wrong_side:
    'The fields do not fit the connector: serverCertificate is for a connector that acts as ' +
    'a server, the other fields are for one that acts as a client (a TCP connector’s own ' +
    'mode decides).',
  tls_settings_unknown:
    'The connector’s TLS settings have a form this version of Fivo does not know; nothing ' +
    'is rewritten. A person must look at them in the engine.',
  address_not_https:
    'The connector’s address is plain http, so TLS would never be used; a person must ' +
    'change the address to https in the engine first.',
  self_signed_needs_checks_off:
    'A certificate to trust is self-signed while a revocation check would stay at hard ' +
    'fail: no connection could work. Call again with selfSignedChecksOff true if every ' +
    'trusted certificate is self-signed.',
  checks_needed:
    'Revocation and hostname checks can be off only when every certificate the connector ' +
    'trusts after the change is self-signed and in the trusted store, and the public ' +
    'certificate authorities are not trusted.',
  dormant_settings:
    'The connector holds earlier TLS settings that are switched off and that this call does ' +
    'not name; turning TLS on would bring them to life. Name them in the call, or a person ' +
    'clears them in the engine first.',
  nothing_to_change: 'The connector already has exactly these settings; nothing was changed.',
  channel_changed:
    'The channel or the connector’s TLS settings changed after the approval was requested; ' +
    'nothing was sent. Call again without approvalId to request a new approval.',
} as const;
export type AssignRefusal = keyof typeof ASSIGN_REFUSALS;
export const ASSIGN_REFUSAL_CODES = Object.keys(ASSIGN_REFUSALS) as AssignRefusal[];

const checkMode = z.enum(['off', 'soft_fail', 'hard_fail']);

/** One connector's TLS settings as a caller is shown them: engine-neutral, aliases only. */
export const tlsSettingsViewSchema = z.strictObject({
  /** False: the connector has no TLS settings of the plugin at all. */
  configured: z.boolean(),
  /** Whether the plugin's TLS is on for the connector. */
  enabled: z.boolean(),
  serverCertificate: z.string().nullable(),
  clientCertificate: z.string().nullable(),
  trustedCertificates: z.array(z.string()),
  trustSystemCertificates: z.boolean(),
  crlCheck: checkMode,
  ocspCheck: checkMode,
  hostnameCheck: z.boolean(),
});
export type TlsSettingsView = z.infer<typeof tlsSettingsViewSchema>;

export const ASSIGN_CONNECTOR_TYPES = [
  'http_listener',
  'http_sender',
  'tcp_listener',
  'tcp_sender',
  'web_service_listener',
  'web_service_sender',
] as const;
export type AssignConnectorType = (typeof ASSIGN_CONNECTOR_TYPES)[number];

/** The connector, and its settings before and after: what a person is asked to approve. */
export const assignPreviewShape = {
  engineId: z.string(),
  channelRowId: z.string(),
  metaDataId: z.number().int(),
  connectorType: z.enum(ASSIGN_CONNECTOR_TYPES),
  side: z.enum(['server', 'client']),
  /** The channel's revision the settings were read at. */
  revision: z.number().int(),
  before: tlsSettingsViewSchema,
  after: tlsSettingsViewSchema,
} as const;

/** The structured part of the refusal `approval_requested`: the approval and the preview. */
export const assignApprovalRequestedSchema = z.strictObject({
  approvalId: z.string(),
  status: z.literal('pending'),
  expiresAt: z.string(),
  /** The one line the person reads in the Fivo app. */
  approvalSummary: z.string(),
  ...assignPreviewShape,
});

/** The tool's answer once the command is queued. */
export const assignCertificateOutputSchema = z.strictObject({
  commandId: z.string(),
  status: z.literal('queued'),
  command: z.literal('channel.update'),
  backupId: z.string(),
  deadlineAt: z.string(),
  confirmation: z.enum(['approval', 'client_form']),
  ...assignPreviewShape,
  summary: z.string(),
  nextStep: z.string(),
});
