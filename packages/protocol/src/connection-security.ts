/**
 * M34 T2 (openspec/changes/connection-security-facts, D-271): the security settings of one
 * connector as the gateway reads them from the definition the inventory sync already reads,
 * and the words for what a connection's encryption rests on.
 *
 * Aliases, modes and yes/no only: never a key, a password, a certificate body or any other
 * part of a definition. A setting is a setting, never proof that a connection was encrypted:
 * the handshake probe (tls-probes.ts) is the proof, and wins where it answered.
 */
import { z } from 'zod';

/** What a connector's settings say about encryption. */
export const CONNECTOR_ENCRYPTION_SETTINGS = ['on', 'off', 'not_known', 'not_applicable'] as const;
export type ConnectorEncryptionSetting = (typeof CONNECTOR_ENCRYPTION_SETTINGS)[number];

/** Whether a listener asks the other side for a certificate. */
export const CLIENT_CERTIFICATE_ASKED = ['none', 'requested', 'required'] as const;
export type ClientCertificateAsked = (typeof CLIENT_CERTIFICATE_ASKED)[number];

/** The most trusted aliases one connector carries; `trusted_cut` says when there were more. */
export const CONNECTOR_SECURITY_TRUSTED_MAX = 64;
export const CONNECTOR_SECURITY_ALIAS_MAX = 255;

const alias = z.string().min(1).max(CONNECTOR_SECURITY_ALIAS_MAX);

/** The `security` field of one connector in the facts frame (inventory.ts). */
export const connectorSecuritySchema = z.strictObject({
  encryption: z.enum(CONNECTOR_ENCRYPTION_SETTINGS),
  /** The alias of the certificate the connector presents; null: none, or not said. */
  own_certificate_alias: alias.nullable(),
  trusted_aliases: z.array(alias).max(CONNECTOR_SECURITY_TRUSTED_MAX),
  trusted_cut: z.boolean(),
  /** Whether the system trust store counts; null: the settings do not say. */
  trust_system: z.boolean().nullable(),
  /** Null: not a listener, or the settings do not say. */
  client_certificate: z.enum(CLIENT_CERTIFICATE_ASKED).nullable(),
});
export type ConnectorSecurityFacts = z.infer<typeof connectorSecuritySchema>;

/** The gateway feature (GATEWAY_FEATURE_MINIMUMS) and the config switch of an engine. */
export const CONNECTION_SECURITY_FEATURE = 'connection_security_facts';

/**
 * Whether a connection counts as encrypted, and what that rests on (D-271):
 *   probe     a handshake that answered: TLS, or a plain listener;
 *   setting   no handshake answered, the connector's settings say on or off;
 *   nothing   neither: not known, and never counted as encrypted.
 */
export const CONNECTION_ENCRYPTION_BASES = ['probe', 'setting', 'nothing'] as const;
export type ConnectionEncryptionBasis = (typeof CONNECTION_ENCRYPTION_BASES)[number];

export const CONNECTION_ENCRYPTION_STATES = [
  'encrypted',
  'not_encrypted',
  'not_known',
  'not_applicable',
] as const;
export type ConnectionEncryptionState = (typeof CONNECTION_ENCRYPTION_STATES)[number];

/** What the settings of a connection say, with "no facts stored" beside the gateway's words. */
export const CONNECTION_SETTING_WORDS = [...CONNECTOR_ENCRYPTION_SETTINGS, 'absent'] as const;
export type ConnectionSettingWord = (typeof CONNECTION_SETTING_WORDS)[number];

/** The answer of the one deciding function (packages/domain, connection-encryption.ts). */
export const ConnectionEncryptionSchema = z.strictObject({
  state: z.enum(CONNECTION_ENCRYPTION_STATES),
  basis: z.enum(CONNECTION_ENCRYPTION_BASES),
  /** The settings' own word; `absent`: the gateway sent none (it needs an update). */
  setting: z.enum(CONNECTION_SETTING_WORDS),
  /** The probe's outcome, as stored; null: no probe stored. */
  probe: z.string().max(32).nullable(),
  /** True when a probe answered and the settings say the opposite: both are shown. */
  differs: z.boolean(),
});
export type ConnectionEncryption = z.infer<typeof ConnectionEncryptionSchema>;
