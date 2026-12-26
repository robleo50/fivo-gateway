/**
 * M32 R1c part 2b (openspec change engine-plugin-watch, task 3.6): what the engine page's
 * plugin card reads and the one thing it writes beside the switch.
 *
 *   GET  /orgs/:orgId/engines/:engineId/plugin             the state the card draws
 *   GET  /orgs/:orgId/engines/:engineId/plugin/records     the record, a page at a time
 *   GET  /orgs/:orgId/engines/:engineId/plugin/faults      the breaks in the record
 *   GET  /orgs/:orgId/engines/:engineId/plugin/addresses   the approved addresses
 *   POST /orgs/:orgId/engines/:engineId/plugin/addresses   approve one more
 *
 * Ids, codes, numbers and addresses only. No answer holds a record's raw line, a hash, a
 * rule set's text or a signature, and none holds a record file's id.
 */
import { z } from 'zod';
import type {
  PLUGIN_CONFIRMATION_KINDS,
  PLUGIN_GUARD_STATES,
  PLUGIN_LINEAGE_STATES,
  PluginConfirmationsResponse,
  PluginRuleCode,
} from './engine-plugin';

const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

/**
 * The kinds a record entry can have; `unknown`: an entry this version cannot read;
 * `event_run`: events Fivo counted and did not keep one by one (R1e), never a line of the
 * plugin's. The filter `event` brings the runs too.
 */
export const PLUGIN_CARD_RECORD_KINDS = [
  'start',
  'save',
  'deploy',
  'event',
  'rules',
  'guard_error',
  'lost',
  'switch',
  'pruned',
  'unknown',
  'event_run',
] as const;
export type PluginCardRecordKind = (typeof PLUGIN_CARD_RECORD_KINDS)[number];

/** Why no rules can be made for an engine right now (the domain's PLUGIN_RULES_HOLDS). */
export const PLUGIN_CARD_RULES_HOLDS = [
  'no_server_id',
  'inventory_incomplete',
  'too_large',
  'too_many_addresses',
  'version_behind',
] as const;
export type PluginCardRulesHold = (typeof PLUGIN_CARD_RULES_HOLDS)[number];

/** The codes of a break in the record (the domain's PLUGIN_STORED_FAULT_CODES). */
export const PLUGIN_CARD_FAULT_CODES = [
  'wrong_hash',
  'gap',
  'repeat',
  'rewritten',
  'new_chain',
  'other_hash',
] as const;
export type PluginCardFaultCode = (typeof PLUGIN_CARD_FAULT_CODES)[number];

/**
 * The fixed codes of an `event` entry: what the plugin makes of the engine's own events
 * (`ACTIONS` in apps/engine-plugin, FivoCore.java). A test reads that file, so a code added
 * there without its place here fails.
 */
export const PLUGIN_EVENT_ACTIONS = [
  'login',
  'logout',
  'logout_inactive',
  'message_view',
  'message_search',
  'message_export',
  'attachment_view',
  'attachment_export',
  'message_remove',
  'message_reprocess',
  'message_send',
  'message_import',
  'settings_change',
  'configuration_restore',
  'global_scripts_change',
  'configuration_map_change',
  'user_create',
  'user_change',
  'user_password_change',
  'user_remove',
  'extension_install',
  'extension_remove',
  'extension_switch',
  'code_template_change',
  'code_template_remove',
  'channel_remove',
  'channel_enable_change',
  'channel_undeploy',
  'alert_change',
  'events_export',
  'events_remove',
] as const;
export type PluginEventAction = (typeof PLUGIN_EVENT_ACTIONS)[number];

export const PluginCardParamsSchema = z.object({ orgId: uuid, engineId: uuid });

/** GET .../plugin/records: every field is optional; anything else is refused. */
export const PluginCardRecordsQuerySchema = z.strictObject({
  kind: z.enum(PLUGIN_CARD_RECORD_KINDS).optional(),
  /** The engine's own channel id. */
  channel: uuid.optional(),
  /** The engine's own user id. */
  user: z
    .string()
    .regex(/^\d{1,9}$/)
    .optional(),
  /** `next` of the page before. */
  cursor: uuid.optional(),
  limit: z
    .string()
    .regex(/^\d{1,3}$/)
    .optional(),
});

/** POST .../plugin/addresses: `channel_id` null is every channel, `port` null every port. */
export const ApprovePluginAddressRequestSchema = z.strictObject({
  channel_id: uuid.nullable(),
  host: z.string().min(1).max(255),
  port: z.number().int().min(1).max(65535).nullable(),
});
export type ApprovePluginAddressRequest = z.infer<typeof ApprovePluginAddressRequestSchema>;

export interface PluginCardPerson {
  id: string;
  /** Null where the reader may not see the name, or the person is gone. */
  name: string | null;
}

export interface PluginCardResponse {
  engine_id: string;
  switch: {
    enabled: boolean;
    set_at: string | null;
    set_by: PluginCardPerson | null;
    /** The caller may switch, approve an address and confirm a break. */
    can_edit: boolean;
  };
  /**
   * The caller may see what the channel page shows them: a connector's address and the
   * engine's user names. False for an auditor.
   */
  details: boolean;
  /** Null until the engine's gateway reported for the first time. */
  plugin: 'absent' | 'present' | 'unreadable' | null;
  /** Why it cannot be read: a fixed code. */
  code: string | null;
  plugin_version: string | null;
  engine_version: string | null;
  guard: (typeof PLUGIN_GUARD_STATES)[number] | null;
  lineage: (typeof PLUGIN_LINEAGE_STATES)[number] | null;
  /** Hops of the message path the plugin could not write; null when the plugin does not say. */
  lineage_lost: number | null;
  reported_at: string | null;
  plugin_started_at: string | null;
  rules: {
    /** The number of the rules the plugin says it holds. */
    held_version: number | null;
    received_at: string | null;
    hold: string | null;
    hold_at: string | null;
    /** The newest rules Fivo made for this engine. */
    newest: {
      version: number;
      made_at: string;
      sent_at: string | null;
      answered_at: string | null;
      accepted: boolean | null;
      refusal: string | null;
    } | null;
  };
  record: {
    /** The highest entry number Fivo holds; 0 before the first. */
    collected: number;
    /** When Fivo stored its newest entry. */
    last_at: string | null;
    /** Entries the plugin says it dropped before it could write them. */
    lost: number;
    breaks: number;
    last_break_at: string | null;
    /**
     * What no admin confirmed yet, counted by the server the way the compliance pass and the
     * confirmation route count it: breaks stored after the last confirmed one, and entries
     * lost since the last confirmation. The buttons and the words follow these, never a time.
     */
    /**
     * Entries the plugin pruned on the engine's server before Fivo collected them: a loss the
     * plugin's own `pruned` entry explains, never a break. `gaps` is how many holes they are.
     */
    pruned: { entries: number; gaps: number; last_at: string | null };
    /** `breaks`: breaks nothing explains; `lost`: lost entries; `pruned`: pruned before collection. */
    unconfirmed: { breaks: number; lost: number; pruned: number };
  };
}

export interface PluginCardRecord {
  id: string;
  n: number;
  kind: PluginCardRecordKind;
  /** The engine's clock. */
  at: string | null;
  received_at: string;
  /** Fivo checked this entry against the one before it. */
  linked: boolean;
  user: { id: number; name: string | null } | null;
  channel: { id: string; name: string | null } | null;
  /** True for a save or deploy the engine made itself (a restore, a start). */
  system?: boolean;
  revision?: number;
  new?: boolean;
  hits?: { code: PluginRuleCode; connector: number | null }[];
  action?: string;
  ok?: boolean;
  version?: number | null;
  accepted?: boolean;
  reason?: string | null;
  hook?: string;
  count?: number;
  on?: boolean;
  /** `pruned`: the last number that went and why (`days` or `cap`). Never a hash. */
  last?: number;
  pruned_reason?: string;
  plugin?: string;
  engine?: string;
  guard?: string;
  lineage?: string;
  /**
   * `event_run`: the events of entries `first` to `last` were counted and their single
   * lines are not kept in Fivo (the engine was above its daily budget of stored events).
   * `n` is `last` and `at` the time of the last event. Never a hash.
   */
  run?: {
    first: number;
    last: number;
    events: number;
    failed: number;
    first_at: string;
    last_at: string;
    /** The UTC day Fivo received them on. */
    day: string;
    by_action: { action: string; events: number }[];
    other_actions: number;
    /** `id` null: events without a user. */
    by_user: { id: number | null; name: string | null; events: number }[];
    other_users: number;
  };
}

export interface PluginCardRecordsResponse {
  records: PluginCardRecord[];
  next: string | null;
}

export interface PluginCardFault {
  id: string;
  code: string;
  /** Who found it: the engine's gateway or Fivo itself. */
  source: 'gateway' | 'hub';
  n: number | null;
  expected: number | null;
  records: number;
  at: string;
  /** `pruned`: the plugin's own pruning explains this gap; it is a loss, not a break. */
  explained_by: 'pruned' | null;
  /** How many entries went in an explained gap. */
  entries: number | null;
}

export interface PluginCardFaultsResponse {
  faults: PluginCardFault[];
}

export interface PluginCardAddress {
  id: string;
  /** Null: every channel of the engine. */
  channel: { id: string; name: string | null } | null;
  /** Null when the reader may not see a connector's address. */
  host: string | null;
  /** Null: every port. */
  port: number | null;
  source: 'first_rule_set' | 'admin';
  approved_by: PluginCardPerson | null;
  approved_at: string;
  /**
   * What a withdrawal's confirmation needs (D-265): the channels with a stored connector
   * that connects to an address this approval covers now. `total` channels, of which
   * `reported` are covered by no other live approval (a withdrawal gets each a finding at the
   * next check), and at most PLUGIN_CARD_SENDING_NAMES_MAX of them by name, those first.
   * Null when the reader may not see a connector's address.
   */
  sending: {
    total: number;
    reported: number;
    channels: { id: string; name: string | null }[];
  } | null;
  /**
   * True when another live approval covers the same host for an overlapping scope (every
   * channel or the same one, every port or the same one). Null with `sending`.
   */
  other_approval: boolean | null;
}

/** An approval that was withdrawn: kept as history, never live again. */
export interface PluginCardWithdrawnAddress {
  id: string;
  channel: { id: string; name: string | null } | null;
  host: string | null;
  port: number | null;
  source: 'first_rule_set' | 'admin';
  approved_by: PluginCardPerson | null;
  approved_at: string;
  withdrawn_by: PluginCardPerson | null;
  withdrawn_at: string;
}

/** The most channel names one approval's `sending` carries. */
export const PLUGIN_CARD_SENDING_NAMES_MAX = 10;
/** The most withdrawn approvals one answer carries, newest first. */
export const PLUGIN_CARD_WITHDRAWN_MAX = 200;

export interface PluginCardAddressesResponse {
  /** The live approvals: what the engine's rule sets approve. */
  addresses: PluginCardAddress[];
  /** Withdrawn approvals, newest withdrawal first, at most PLUGIN_CARD_WITHDRAWN_MAX. */
  withdrawn: PluginCardWithdrawnAddress[];
  withdrawn_total: number;
  /** False: `host` is null on every row. */
  hosts_shown: boolean;
}

/** POST .../plugin/addresses/:addressId/withdraw. */
export const WithdrawPluginAddressParamsSchema = z.object({
  orgId: uuid,
  engineId: uuid,
  addressId: uuid,
});

export interface WithdrawPluginAddressResponse {
  /** False: it was withdrawn already. */
  withdrawn: boolean;
}

/** One row of GET .../plugin-confirmations, as the route answers it. */
export type PluginConfirmationKind = (typeof PLUGIN_CONFIRMATION_KINDS)[number];
export type PluginConfirmation = PluginConfirmationsResponse['confirmations'][number];
