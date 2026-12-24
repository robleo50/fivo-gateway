/**
 * M20 U7a: message content for named people (D-155, D-170, D-177). The api routes:
 *
 *   GET  /orgs/:orgId/engines/:engineId/channels/:channelId/messages/:messageId/content
 *   GET  /orgs/:orgId/engines/:engineId/channels/:channelId/messages/:messageId/attachments/:attachmentId
 *   POST /orgs/:orgId/engines/:engineId/channels/:channelId/messages/search
 *        a message list with OIE's content search (the body: read.message_list's arguments
 *        without channel_id); the answer is metadata only, as the plain list
 *   GET  /orgs/:orgId/engines/:engineId/content-switch     the engine's content switch
 *   PUT  /orgs/:orgId/engines/:engineId/content-switch     an organization admin turns it on or off
 *   GET  /orgs/:orgId/content-viewers                      the organization's named viewers
 *   POST /orgs/:orgId/content-viewers                      an organization admin names one
 *   POST /orgs/:orgId/content-viewers/:viewerId/revoke     an organization admin revokes one
 *
 * Content opens only when ALL hold: the person is a named, unexpired, unrevoked content viewer
 * of the organization; the engine's content switch is on; the engine is a test engine
 * (`phi_classification = 'test'`) until D-160's second sign-in step is built; the engine's
 * gateway is of the `message_content` release. The content is relayed and never stored,
 * logged or cached (Cache-Control: no-store); every open is audited without content.
 *
 * `channelId` is the engine's own channel id (a UUID), as the people's reads take it.
 */
import { z } from 'zod';
import type { ReadResult, readArgsSchemas } from './engine-reads';

const Uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());
const IsoTime = z.iso.datetime({ offset: true });

/**
 * The reasons a content route refuses, for the web to show (the `reason` of ErrorResponse).
 * Fixed codes, never engine text.
 */
export const CONTENT_REFUSAL_REASONS = [
  /** The engine's content switch is off. */
  'off_for_engine',
  /** The person is not a named content viewer of the organization, or no longer is. */
  'not_a_viewer',
  /**
   * The engine is not a test engine (M27 U9): the person has no authenticator app, or the
   * fresh check was not made with its code.
   */
  'second_factor_needed',
  /** The engine's gateway is older than the `message_content` release. */
  'gateway_too_old',
  /** The message or attachment is over the content reply limit. */
  'content_too_large',
  /**
   * A content search cannot be audited: BACKUP_SECRETS_KEY is not set on the api, so the keyed
   * hash of the search text cannot be made. Nothing is sent to the engine.
   */
  'search_key_missing',
] as const;
export type ContentRefusalReason = (typeof CONTENT_REFUSAL_REASONS)[number];

/** Path of the content route. */
export const MessageContentParamsSchema = z.object({
  orgId: Uuid,
  engineId: Uuid,
  channelId: Uuid,
  messageId: z
    .string()
    .regex(/^[1-9][0-9]{0,15}$/)
    .transform(Number)
    .refine((value) => Number.isSafeInteger(value)),
});

/** Query of the content route: one connector only, when given (0 is the source). */
export const MessageContentQuerySchema = z.strictObject({
  metaDataId: z
    .string()
    .regex(/^[0-9]{1,3}$/)
    .transform(Number)
    .optional(),
});

/** Path of the attachment route. */
export const MessageAttachmentParamsSchema = MessageContentParamsSchema.extend({
  attachmentId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/),
});

/** Path of the content search route. */
export const MessageSearchParamsSchema = z.object({
  orgId: Uuid,
  engineId: Uuid,
  channelId: Uuid,
});

/** Body of the content search route: the list's arguments, the channel from the path. */
export const MessageSearchBodySchema = z
  .record(z.string(), z.unknown())
  .refine((body) => !Object.prototype.hasOwnProperty.call(body, 'channel_id'), {
    message: 'the channel comes from the path',
  });

/** GET .../content. `pending`: no answer in time, nothing kept; ask again. */
export type MessageContentResponse =
  | {
      engineId: string;
      commandId: string;
      status: 'done';
      result: ReadResult<'read.message_content'>;
    }
  | { engineId: string; commandId: string; status: 'pending' };

/** GET .../attachments/:attachmentId. */
export type MessageAttachmentResponse =
  | {
      engineId: string;
      commandId: string;
      status: 'done';
      result: ReadResult<'read.message_attachment'>;
    }
  | { engineId: string; commandId: string; status: 'pending' };

/** POST .../messages/search. */
export type MessageSearchResponse =
  | {
      engineId: string;
      commandId: string;
      status: 'done';
      result: ReadResult<'read.message_list'>;
    }
  | { engineId: string; commandId: string; status: 'pending' };

/** GET .../content-switch. */
export const ContentSwitchResponseSchema = z.strictObject({
  engineId: z.uuid(),
  /**
   * True while the switch counts as on: turned on, the engine not retired, and the engine's
   * classification still the one it had when the switch was turned on (and one content is
   * allowed for). After a reclassification an admin turns it on again.
   */
  enabled: z.boolean(),
  /** True when the engine is a test engine (`phi_classification = 'test'`). */
  testEngine: z.boolean(),
  /**
   * True when the engine is not a test engine and the caller has no authenticator app: content
   * cannot open for them until they set one up (M27 U9).
   */
  secondFactorNeeded: z.boolean(),
  /** True when the caller is an organization admin and may turn the switch. */
  canManage: z.boolean(),
  setAt: IsoTime.nullable(),
  setByUserId: z.uuid().nullable(),
});
export type ContentSwitchResponse = z.infer<typeof ContentSwitchResponseSchema>;

/** PUT .../content-switch. */
/**
 * The fixed code of the ticked sentence, for an engine that is not a test engine (M27 U9):
 * its messages hold real patient data, who can open them, every view is recorded, and the
 * customer agreement (BAA) must cover it.
 */
export const CONTENT_SWITCH_ACKNOWLEDGEMENT = 'patient_data_acknowledged';
export const SetContentSwitchRequestSchema = z.strictObject({
  enabled: z.boolean(),
  acknowledgement: z.literal(CONTENT_SWITCH_ACKNOWLEDGEMENT).optional(),
});
export type SetContentSwitchRequest = z.infer<typeof SetContentSwitchRequestSchema>;

/** The longest an operator staff member is named for (D-155). */
export const OPERATOR_VIEWER_MAX_DAYS = 30;

/** POST /orgs/:orgId/content-viewers. Operator staff need `expiresAt`, at most 30 days on. */
export const AddContentViewerRequestSchema = z.strictObject({
  userId: Uuid,
  expiresAt: IsoTime.optional(),
});
export type AddContentViewerRequest = z.infer<typeof AddContentViewerRequestSchema>;

export const ContentViewerParamsSchema = z.object({ orgId: Uuid, viewerId: Uuid });

export const ContentViewerSchema = z.strictObject({
  viewerId: z.uuid(),
  userId: z.uuid(),
  /** True when the person holds no membership of the organization itself (operator staff). */
  operatorStaff: z.boolean(),
  grantedAt: IsoTime,
  grantedByUserId: z.uuid(),
  expiresAt: IsoTime.nullable(),
});
export type ContentViewer = z.infer<typeof ContentViewerSchema>;

/** GET /orgs/:orgId/content-viewers: the viewers in force now (not expired, not revoked). */
export const ContentViewersResponseSchema = z.strictObject({
  viewers: z.array(ContentViewerSchema),
});
export type ContentViewersResponse = z.infer<typeof ContentViewersResponseSchema>;

/** The arguments of read.message_list, for the search body's type. */
export type MessageSearchBody = Omit<
  z.input<(typeof readArgsSchemas)['read.message_list']>,
  'channel_id'
>;
