/**
 * M17 F10 (openspec/changes/m17-channel-context/design.md): what each channel is for and
 * which partners it talks to. People confirm; Fivo suggests from fixed rules and says why;
 * agents propose. The routes under /orgs/:orgId/compliance/inventory, the Purpose view of
 * the Inventory tab and the two tools use these shapes.
 *
 * A context only labels a channel. A suggestion is worked out when read and never stored;
 * every answer marks it as a suggestion. The tool answers carry ids and fixed codes: never
 * a partner's name or code, a person's name or a proposal's rationale.
 */
import { z } from 'zod';
import { PROPOSAL_DECISIONS, PROPOSAL_RATIONALE_MAX } from './asset-inventory';

const Uuid = z.uuid();
const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const IsoTime = z.string().min(1);

export const CHANNEL_CARRIES = [
  'orders',
  'results',
  'patient_data',
  'billing',
  'report',
  'reference_data',
  'mixed',
] as const;
export type ChannelCarries = (typeof CHANNEL_CARRIES)[number];
export const CHANNEL_JOBS = [
  'receive',
  'process',
  'make_report',
  'route',
  'send',
  'maintenance',
] as const;
export type ChannelJob = (typeof CHANNEL_JOBS)[number];
export const PARTNER_KINDS = [
  'own_lab',
  'reference_lab',
  'clinic',
  'instrument',
  'agency',
  'vendor',
] as const;
export type PartnerKind = (typeof PARTNER_KINDS)[number];

/** `none`: nobody set a value. `check_again`: confirmed, and the channel changed since. */
export const CHANNEL_CONTEXT_STATES = ['confirmed', 'check_again', 'none'] as const;
export type ChannelContextState = (typeof CHANNEL_CONTEXT_STATES)[number];

export const CHANNEL_CONTEXT_LIMITS = {
  partnerNameMax: 100,
  partnerCodeMax: 100,
  /** Codes one "add a partner" request carries. */
  partnerCodesPerRequest: 20,
  /** Partners one organization lists. */
  maxPartners: 2000,
  /** Channels one bulk request sets. */
  bulkMax: 200,
  /** Channels one fivo_propose_channel_context call proposes for. */
  proposeMax: 25,
  /** Channels of one engine one answer for people lists. */
  maxChannels: 5000,
} as const;

/** Said with every answer that carries suggestions. */
export const CHANNEL_CONTEXT_SUGGESTION_NOTE =
  'A suggestion is worked out by fixed rules from the channel name, its group, its ' +
  'connectors and its certain links. It is not a context: only what a person confirmed ' +
  'counts, and a field without a confirmed value is not set.';

// ---------------------------------------------------------------------------------------
// Suggestions
// ---------------------------------------------------------------------------------------

/** The fixed rule behind a suggestion. */
export const CONTEXT_SUGGESTION_RULES = [
  'word_in_channel_name',
  'word_in_group_name',
  'document_writer',
  'only_channel_writers',
  'linked_in_and_sends_outside',
  'listener_without_link_in',
  'partner_name_in_channel_name',
  'partner_name_in_group_name',
  'partner_code_in_channel_name',
  'partner_code_in_group_name',
] as const;
export type ContextSuggestionRule = (typeof CONTEXT_SUGGESTION_RULES)[number];

const Reason = z.strictObject({
  rule: z.enum(CONTEXT_SUGGESTION_RULES),
  /** One fixed sentence; it names a word of Fivo's own list, never a partner. */
  reason: z.string().max(200),
});
export const ChannelContextSuggestionSchema = z.strictObject({
  carries: Reason.extend({ value: z.enum(CHANNEL_CARRIES) }).nullable(),
  job: Reason.extend({ value: z.enum(CHANNEL_JOBS) }).nullable(),
  fromPartner: Reason.extend({ partnerId: Id }).nullable(),
  toPartner: Reason.extend({ partnerId: Id }).nullable(),
});
export type ChannelContextSuggestion = z.infer<typeof ChannelContextSuggestionSchema>;

// ---------------------------------------------------------------------------------------
// Partners (routes for people)
// ---------------------------------------------------------------------------------------

const PartnerName = z.string().min(1).max(CHANNEL_CONTEXT_LIMITS.partnerNameMax);
const PartnerCode = z.string().min(1).max(CHANNEL_CONTEXT_LIMITS.partnerCodeMax);

export const PartnerCodeSchema = z.strictObject({
  id: Id,
  code: z.string(),
  /** Null: the code means this partner on every channel. */
  channelRowId: Id.nullable(),
  channelName: z.string().nullable(),
});
export const PartnerSchema = z.strictObject({
  id: Id,
  name: z.string(),
  kind: z.enum(PARTNER_KINDS),
  retiredAt: IsoTime.nullable(),
  codes: z.array(PartnerCodeSchema),
});
export type Partner = z.infer<typeof PartnerSchema>;

/** GET /orgs/:orgId/compliance/inventory/partners, and the answer of every partner write. */
export const PartnersResponseSchema = z.strictObject({
  serverTime: IsoTime,
  /** Whether the caller may change partners and contexts and decide proposals. */
  canManage: z.boolean(),
  partners: z.array(PartnerSchema),
});
export type PartnersResponse = z.infer<typeof PartnersResponseSchema>;

export const PartnerParamsSchema = z.object({ orgId: Uuid, partnerId: Uuid });
export const PartnerCodeParamsSchema = z.object({ orgId: Uuid, partnerId: Uuid, codeId: Uuid });
export const ContextProposalParamsSchema = z.object({ orgId: Uuid, proposalId: Uuid });

export const AddPartnerRequestSchema = z.strictObject({
  name: PartnerName,
  kind: z.enum(PARTNER_KINDS),
  codes: z.array(PartnerCode).max(CHANNEL_CONTEXT_LIMITS.partnerCodesPerRequest).default([]),
});
export type AddPartnerRequest = z.input<typeof AddPartnerRequestSchema>;
export const UpdatePartnerRequestSchema = z.strictObject({
  name: PartnerName,
  kind: z.enum(PARTNER_KINDS),
});
export type UpdatePartnerRequest = z.infer<typeof UpdatePartnerRequestSchema>;
export const AddPartnerCodeRequestSchema = z.strictObject({
  code: PartnerCode,
  channelRowId: Uuid.nullable().default(null),
});
export type AddPartnerCodeRequest = z.input<typeof AddPartnerCodeRequestSchema>;

// ---------------------------------------------------------------------------------------
// Contexts (routes for people)
// ---------------------------------------------------------------------------------------

const ContextValuesSchema = z.strictObject({
  carries: z.enum(CHANNEL_CARRIES).nullable(),
  job: z.enum(CHANNEL_JOBS).nullable(),
  fromPartnerId: Id.nullable(),
  toPartnerId: Id.nullable(),
});
export type ChannelContextValues = z.infer<typeof ContextValuesSchema>;

const EngineContextChannelSchema = z.strictObject({
  channelRowId: Id,
  name: z.string(),
  group: z.strictObject({ id: z.string(), name: z.string().nullable() }).nullable(),
  state: z.enum(CHANNEL_CONTEXT_STATES),
  /** What a person confirmed; null while nothing is set. */
  context: ContextValuesSchema.extend({
    updatedAt: IsoTime,
    updatedByName: z.string().nullable(),
  }).nullable(),
  /** The channel's facts as they are now: a confirm request sends this back. */
  basis: z.string().regex(/^[0-9a-f]{64}$/),
  /** Suggestions for the fields without a confirmed value. Never stored. */
  suggestion: ChannelContextSuggestionSchema,
  openProposal: ContextValuesSchema.extend({
    id: Id,
    /** The agent's own words: for people only. */
    rationale: z.string(),
    proposedByAgentId: Id,
    proposedByAgentName: z.string().nullable(),
    createdAt: IsoTime,
  }).nullable(),
});
export type EngineContextChannel = z.infer<typeof EngineContextChannelSchema>;

export const CONTEXT_LEFT_OUT_REASONS = ['channel_removed', 'changed'] as const;
const LeftOutSchema = z.strictObject({
  channelRowId: Id,
  /** `changed`: the channel's facts are not the ones the person saw. */
  reason: z.enum(CONTEXT_LEFT_OUT_REASONS),
});

/** GET /orgs/:orgId/compliance/inventory/engines/:engineId/contexts and every context write. */
export const EngineContextsResponseSchema = z.strictObject({
  serverTime: IsoTime,
  engineId: Id,
  canManage: z.boolean(),
  suggestionNote: z.string(),
  channels: z.array(EngineContextChannelSchema),
  /** Every partner of the organization, retired ones too (a context may still name one). */
  partners: z.array(PartnerSchema),
  truncated: z.boolean(),
  /** After a bulk write: the channels it did not store, and why. */
  leftOut: z.array(LeftOutSchema),
  /** After a bulk write: how many channels really changed. */
  changed: z.number().int().nonnegative().nullable(),
});
export type EngineContextsResponse = z.infer<typeof EngineContextsResponseSchema>;

/**
 * PUT .../inventory/engines/:engineId/contexts. A field left out stays as it is; a field
 * sent as null is cleared. `basis` is the one the person saw: a channel whose facts differ
 * now is left out and listed. A channel with a basis and no field is confirmed again.
 */
export const SetChannelContextsRequestSchema = z.strictObject({
  channels: z
    .array(
      z.strictObject({
        channelRowId: Uuid,
        basis: z.string().regex(/^[0-9a-f]{64}$/),
        carries: z.enum(CHANNEL_CARRIES).nullable().optional(),
        job: z.enum(CHANNEL_JOBS).nullable().optional(),
        fromPartnerId: Uuid.nullable().optional(),
        toPartnerId: Uuid.nullable().optional(),
      }),
    )
    .min(1)
    .max(CHANNEL_CONTEXT_LIMITS.bulkMax),
});
export type SetChannelContextsRequest = z.infer<typeof SetChannelContextsRequestSchema>;

export { PROPOSAL_DECISIONS as CONTEXT_PROPOSAL_DECISIONS };

// ---------------------------------------------------------------------------------------
// fivo_propose_channel_context (fivo_list_channel_contexts is in agent-tools.ts)
// ---------------------------------------------------------------------------------------

export const PROPOSE_CHANNEL_CONTEXT_TOOL = 'fivo_propose_channel_context';

export const PROPOSE_CONTEXT_OUTCOMES = [
  'stored',
  'proposal_open',
  'channel_removed',
  'unknown_partner',
  'nothing_new',
] as const;
export type ProposeContextOutcome = (typeof PROPOSE_CONTEXT_OUTCOMES)[number];

export const ProposeChannelContextInputSchema = z.strictObject({
  /** Left out: the token's organization. */
  organizationId: Id.optional(),
  engineId: Id,
  channels: z
    .array(
      z.strictObject({
        channelRowId: Id.describe('Fivo’s channel row id (fivo_list_channels), never a name.'),
        carries: z.enum(CHANNEL_CARRIES).optional(),
        job: z.enum(CHANNEL_JOBS).optional(),
        fromPartnerId: Id.optional().describe('A partner id from fivo_list_channel_contexts.'),
        toPartnerId: Id.optional(),
        rationale: z
          .string()
          .min(1)
          .max(PROPOSAL_RATIONALE_MAX)
          .describe(
            'Why, in one line of at most 500 characters. No patient data, no message ' +
              'content, no password, key or token.',
          ),
      }),
    )
    .min(1)
    .max(CHANNEL_CONTEXT_LIMITS.proposeMax),
});
export type ProposeChannelContextInput = z.infer<typeof ProposeChannelContextInputSchema>;

export const ProposeChannelContextOutputSchema = z.strictObject({
  engineId: Id,
  results: z
    .array(
      z.strictObject({
        channelRowId: Id,
        outcome: z.enum(PROPOSE_CONTEXT_OUTCOMES),
        /** The stored proposal; null unless the outcome is `stored`. */
        proposalId: Id.nullable(),
      }),
    )
    .max(CHANNEL_CONTEXT_LIMITS.proposeMax),
  stored: z.number().int().nonnegative(),
  summary: z.string(),
});
export type ProposeChannelContextOutput = z.infer<typeof ProposeChannelContextOutputSchema>;

// ---------------------------------------------------------------------------------------
// The rows of fivo_list_channel_contexts
// ---------------------------------------------------------------------------------------

const ToolText = z.string().max(255);
export const AgentChannelContextSchema = z.strictObject({
  channelRowId: Id,
  name: ToolText,
  group: z.strictObject({ id: ToolText, name: ToolText.nullable() }).nullable(),
  state: z.enum(CHANNEL_CONTEXT_STATES),
  /** What a person confirmed; null while nothing is set. Partners are ids. */
  confirmed: ContextValuesSchema.extend({ updatedAt: IsoTime }).nullable(),
  /** Suggestions only, for the fields without a confirmed value: not a context. */
  suggestion: ChannelContextSuggestionSchema,
  /** The proposal that waits for a person; its rationale is never returned. */
  openProposal: ContextValuesSchema.extend({
    id: Id,
    proposedByAgentId: Id,
    createdAt: IsoTime,
  }).nullable(),
});
export type AgentChannelContext = z.infer<typeof AgentChannelContextSchema>;

/** Which list a call of fivo_list_channel_contexts pages. */
export const CHANNEL_CONTEXT_INCLUDES = ['channels', 'partners'] as const;
export type ChannelContextInclude = (typeof CHANNEL_CONTEXT_INCLUDES)[number];

/**
 * A partner: its id, name and kind. With include 'partners' also its codes (a code and the
 * channel it is limited to, null for every channel). A name and a code are an organization's
 * own names, so they stay out of every audit row and log line.
 */
export const AgentContextPartnerSchema = z.strictObject({
  id: Id,
  name: ToolText,
  kind: z.enum(PARTNER_KINDS),
  retired: z.boolean(),
  codes: z
    .array(z.strictObject({ code: ToolText, channelRowId: Id.nullable() }))
    .max(200)
    .optional(),
  /** True: the partner has more codes than the 200 given. */
  codesCut: z.boolean().optional(),
});
