import { z } from 'zod';
import { TLS_PROBE_OUTCOMES } from './tls-probes';
import { TOPOLOGY_CERTAINTIES, TOPOLOGY_CONNECTION_RULES } from './topology';

// M35 F2a (D-269 to D-271, D-275; openspec/changes/topology-secure-connection, design.md
// "The fix job (0171)"): a fix from the map that needs more than one command is one stored
// job with its steps. This file holds the fixed words of the record (0171 checks the same
// lists) and what a reader of a job is given: ids, fixed words, digests, revisions and
// times. No schema here has a field for a definition, a key or a certificate body.

/** What a job fixes. `renew_certificate` is F3's and `message_limit` F4's. */
export const FIX_JOB_KINDS = ['secure_connection', 'renew_certificate', 'message_limit'] as const;
export type FixJobKind = (typeof FIX_JOB_KINDS)[number];

/**
 * `waiting` is for a partner (F2b, F3b). `needs_person` never moves by itself. `lapsed` is a
 * proposal nobody answered for FIX_JOB_PROPOSAL_DAYS.
 */
export const FIX_JOB_STATES = [
  'proposed',
  'running',
  'waiting',
  'needs_person',
  'done',
  'put_back',
  'put_back_failed',
  'declined',
  'cancelled',
  'lapsed',
] as const;
export type FixJobState = (typeof FIX_JOB_STATES)[number];

/** The states a job does not leave. */
export const FIX_JOB_END_STATES = [
  'done',
  'put_back',
  'put_back_failed',
  'declined',
  'cancelled',
  'lapsed',
] as const satisfies readonly FixJobState[];

export const isFixJobEnd = (state: FixJobState): boolean =>
  (FIX_JOB_END_STATES as readonly FixJobState[]).includes(state);

/** Which way a running job goes: on with its steps, or putting back what it changed. */
export const FIX_JOB_DIRECTIONS = ['forward', 'put_back'] as const;
export type FixJobDirection = (typeof FIX_JOB_DIRECTIONS)[number];

/**
 * `issued` has its command. `unknown`: the command was sent and no answer came. `put_back`:
 * a step that had worked and whose change was taken back.
 */
export const FIX_STEP_STATES = [
  'pending',
  'issued',
  'ok',
  'failed',
  'unknown',
  'skipped',
  'put_back',
] as const;
export type FixStepState = (typeof FIX_STEP_STATES)[number];

/**
 * The steps that are ONE handshake with a listener (gate B, C2). Such a step changes nothing,
 * so its missing answer hides nothing: the job may make a NEW handshake, as a new step, once a
 * person let it go on. The step itself keeps its one command and stays `unknown`.
 */
export const FIX_LOOK_STEP_KINDS = ['look_receiver', 'handshake', 'check_plain'] as const;
type LookStep = { number: number; kind: string; put_back: boolean; state: string };
export const isUnknownLook = (step: LookStep): boolean =>
  step.state === 'unknown' && (FIX_LOOK_STEP_KINDS as readonly string[]).includes(step.kind);
/** A handshake without an answer that a later step made again: nothing asks about it any more. */
export const isRetakenLook = (step: LookStep, steps: readonly LookStep[]): boolean =>
  isUnknownLook(step) &&
  steps.some(
    (one) => one.number > step.number && one.kind === step.kind && one.put_back === step.put_back,
  );

/** The steps of the fixes of F2a. A later slice adds its own. */
export const FIX_STEP_KINDS = [
  'backup',
  // One handshake before anything is written: the receiver's listener runs, and is plain.
  'look_receiver',
  'export_public',
  'import_trusted',
  'pause_sender',
  'assign_receiver',
  'assign_sender',
  'handshake',
  'test_connection',
  'resume_sender',
  // Putting back.
  'backup_before_rollback',
  'rollback',
  'redeploy',
  'remove_trusted',
  'check_plain',
  // Renewing a certificate in the safe order (M35 F3a).
  'prepare_renewal',
  'backup_before_trust',
  'trust_both',
  'switch',
  'watch',
  'backup_before_drop',
  'drop_old',
  'remove_old',
  // Its way back.
  'rollback_renewal',
  'backup_before_restore',
  'restore_trust',
  'remove_imported',
] as const;
export type FixStepKind = (typeof FIX_STEP_KINDS)[number];

/**
 * The only commands a step may carry (0171: the check of fix_job_steps.tool and the worker's
 * branch of commands_user_issue hold the same list).
 */
export const FIX_STEP_TOOLS = [
  'backup.channel',
  'certificate.export_public',
  'certificate.import_trusted',
  'certificate.assign',
  'certificate.remove',
  'channel.rollback',
  'channel.redeploy',
  'channel.pause',
  'channel.resume',
  'certificate.listener_handshake',
  'certificate.rollback_renewal',
] as const;
export type FixStepTool = (typeof FIX_STEP_TOOLS)[number];

/**
 * Whether a tool changes an engine. A step with such a tool at `ok` or `unknown` must have
 * its put-back planned, or the job ends `put_back_failed`: it never says `put_back` over a
 * change nobody took back. One answer per tool: a new tool does not compile without its own.
 */
export const FIX_STEP_TOOL_CHANGES = {
  'backup.channel': false,
  'certificate.export_public': false,
  'certificate.import_trusted': true,
  'certificate.assign': true,
  'certificate.remove': true,
  'channel.rollback': true,
  'channel.redeploy': true,
  'channel.pause': true,
  'channel.resume': true,
  'certificate.listener_handshake': false,
  'certificate.rollback_renewal': true,
} as const satisfies Record<FixStepTool, boolean>;

/**
 * The codes of a failed answer that say nothing is left written: the command put its own
 * change back. Any other failed answer of a tool that changes an engine does not say, and
 * its step is `unknown`.
 */
export const FIX_ANSWERS_NOTHING_WRITTEN = ['rolled_back'] as const;

/**
 * Failed answers of the gateway that its own code proves to mean "nothing was sent to the
 * engine", per tool, each with the line that proves it. A failed answer of a tool that
 * changes an engine and is not here leaves its step `unknown`. `certificate.assign` is not
 * here: its answer carries its own status (`failed`: nothing written; `rolled_back`;
 * `rollback_failed`), which the hub records as the step's proof (recordFixStepProof).
 */
export const FIX_ANSWERS_NOTHING_SENT: Readonly<Record<string, readonly string[]>> = {
  // apps/gateway/src/commands.ts, #control: `engine_not_ready` is answered before the
  // session is used; `not_deployed` (a redeploy of a channel that is not deployed) before
  // the control is sent.
  'channel.pause': ['engine_not_ready'],
  'channel.resume': ['engine_not_ready'],
  'channel.redeploy': ['engine_not_ready', 'not_deployed'],
};

/**
 * Failed answers of a handshake that prove that none was made (apps/gateway/src/cert-install.ts,
 * handshake: each is answered before the listener is dialled). The check is then known to be
 * missing: a failed check. Any other failed answer (`probe_failed`: the probe itself broke)
 * does not say what the listener did, and its step is `unknown` (gate B, N2).
 */
export const FIX_ANSWERS_NO_HANDSHAKE: readonly string[] = [
  'engine_not_ready',
  'engine_unreachable',
  'probe_off',
  'not_a_listener',
  'listener_address_unknown',
];

/**
 * M35 F2a: one handshake now with the listener of one connector (channel id, connector
 * number), with the gateway's existing probe code: no byte is sent and nothing is written.
 * A gateway at the `cert_public_export` minimum runs it.
 */
export const CERT_LISTENER_HANDSHAKE_TOOL = 'certificate.listener_handshake';
export const CertListenerHandshakeArgsSchema = z.strictObject({
  channel_id: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/),
  meta_data_id: z.number().int().min(0).max(100_000),
});
export type CertListenerHandshakeArgs = z.infer<typeof CertListenerHandshakeArgsSchema>;
/** The answer: an outcome, the leaf's fingerprint and a count. No certificate body. */
export const CertListenerHandshakeAnswerSchema = z.strictObject({
  outcome: z.enum(TLS_PROBE_OUTCOMES),
  leaf_fingerprint_sha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .nullable(),
  attempts: z.number().int().min(1).max(1000),
});
export type CertListenerHandshakeAnswer = z.infer<typeof CertListenerHandshakeAnswerSchema>;

/** The argument of `channel.pause` a fix job sets: a channel that does not run is left as it is. */
export const FIX_PAUSE_ONLY_IF_STARTED = 'only_if_started';
/** The argument of the sender's `certificate.assign` when this job paused its channel. */
export const FIX_PAUSED_BY_JOB_ARGUMENT = 'paused_by_fix_job';
/**
 * What the hub writes on an issued step from the gateway's own answer, before the command
 * is final: the proof the pass settles the step on.
 */
export const FIX_STEP_PROOFS = [
  // certificate.assign, from the answer's own status.
  'answer_failed',
  'answer_rolled_back',
  'answer_rolled_back_left_paused',
  'answer_rollback_failed',
  // certificate.listener_handshake, compared with the certificate the receiver was given.
  'presented',
  'other_certificate',
  'no_tls',
  'handshake_failed',
  'listener_unreachable',
  // backup.channel right before a put-back writes: that definition compared with the job's own
  // backup and with what the job wrote (the words of "Read the engine again").
  'as_before',
  'as_planned',
  'neither',
] as const;
export type FixStepProof = (typeof FIX_STEP_PROOFS)[number];

/** The answer that says the engine's own way back failed: the job ends `put_back_failed`. */
export const FIX_ANSWER_ROLLBACK_FAILED = 'rollback_failed';

/** How long a pending step may wait for its arguments before a person is asked. */
export const FIX_STEP_ARGUMENTS_WAIT_SECONDS = 600;

/** What a read of the engine says about a step or a side. */
export const FIX_READINGS = ['as_before', 'as_planned', 'neither'] as const;
export type FixReading = (typeof FIX_READINGS)[number];

/**
 * The tools of a step that only an admin at organization or operator level may have issued
 * in their name (the rule of 0144 for a trusted certificate and its removal).
 */
export const FIX_STEP_ADMIN_TOOLS = [
  'certificate.import_trusted',
  'certificate.remove',
  // Only in a job of kind renew_certificate, which is an admin's as a whole (0171).
  'certificate.rollback_renewal',
] as const satisfies readonly FixStepTool[];

/** A proposal nobody answered lapses after this many days, as a certificate creation does. */
export const FIX_JOB_PROPOSAL_DAYS = 14;

/** How many proposals one agent may have open at once in one organization. */
export const FIX_JOB_MAX_OPEN_PROPOSALS = 5;

/** The longest text a step's arguments may hold (0171, fix_job_steps_arguments). */
export const FIX_STEP_ARGUMENT_MAX_CHARS = 512;

/** The one argument a command carries beside its step's own: a public certificate. */
export const FIX_STEP_CARRIED_ARGUMENT = 'certificate_pem';

/** Why a job or a step ended as it did, and why a call was refused. Fixed words only. */
export const FIX_JOB_CODES = [
  // A step.
  'command_not_sent',
  'result_unknown',
  'refused_by_gateway',
  'step_failed',
  'rolled_back',
  'rollback_failed',
  'as_before',
  'as_planned',
  'neither',
  // A step that watches or tests (D-271): what its own evidence says.
  'tested',
  'tested_idle',
  'test_failed',
  'test_not_seen',
  'plain_again',
  'not_plain',
  'fingerprint_mismatch',
  // The one handshake of a step (d), and the sender's own state (b, c).
  'presented',
  'other_certificate',
  'no_tls',
  'handshake_failed',
  'listener_unreachable',
  'not_started',
  'not_paused',
  'rolled_back_left_paused',
  'left_undeployed',
  'left_paused',
  // A put-back that would write on a side nobody compared: nothing is written there.
  'not_compared',
  // A job.
  'completed',
  'check_failed',
  'put_back_step_failed',
  'confirmer_lost_role',
  'engine_cannot',
  'declined_by_person',
  'cancelled_by_person',
  'not_answered',
  'settled_by_person',
  'read_settled',
  'arguments_missing',
  'put_back_not_planned',
  'sender_not_resumed',
  'role_missing',
  'approval_ref_required',
  'backup_missing',
  // A refusal.
  'wrong_state',
  'not_allowed',
  'kind_not_available',
  'job_open_on_channel',
  'gateway_outdated',
  'map_changes_off',
  // topology-fixes-release.ts: no fix is started from the map.
  'topology_fixes_off',
  'ca_signed_by_person',
  'channel_changed',
  'no_steps',
  // An agent has as many open proposals as it may have (FIX_JOB_MAX_OPEN_PROPOSALS).
  'too_many_open',
  'digest_mismatch',
  'step_unknown',
  'forward_step_failed',
  'put_back_started',
  'same_channel',
  'not_a_proposal',
  'ends_not_connected',
  'other_senders',
  'outside_senders_not_confirmed',
  'receiver_not_running',
  'sender_would_start',
  // Renewing a certificate in the safe order (M35 F3a): a step.
  'prepared',
  'installed',
  'install_missed',
  'prepare_timeout',
  'renewal_ended',
  'watched_ok',
  'watched_idle',
  'watch_error',
  'already_gone',
  // The job waits for a person.
  'senders_idle',
  'old_trust_left',
  // The job is at its end, and a connector or an entry still trusts the old certificate.
  'completed_old_trust_left',
  // A refusal.
  'held_by_fix_job',
  'old_trust_removed',
  'nothing_idle',
  'no_trusting_end',
  'not_known_not_confirmed',
  'partner_later',
  'too_many_trusting',
  'trusted_list_full',
  'trusting_not_running',
  'changes_not_deployed',
  'trusting_backup_missing',
  // Right before the switch: who trusts the certificate is not what the person confirmed.
  'trust_changed',
  'trust_facts_old',
  'not_known_changed',
  // A refusal: a name no stored certificate stands behind, where it may be the old one.
  'alias_not_known',
  // A watched sender (RENEW_NOT_PROVEN_REASONS): under way, and why it is not proven.
  'watching',
  'engine_not_read',
  'not_running',
  'errors_while_switching',
  'counter_reset',
  'queue_grew',
  'several_destinations',
  'not_measured',
  'only_filtered',
  'nothing_sent',
] as const;
export type FixJobCode = (typeof FIX_JOB_CODES)[number];

const Uuid = z.string().uuid();
const Digest = z.string().regex(/^[0-9a-f]{64}$/);
const Code = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);
const Time = z.string().datetime({ offset: true });

/**
 * Why a sender is not proven after the switch (M35 F3a). Its own counts prove it where the
 * gateway reports them (`connector_counters`, 0172). Else the stored counts are the totals of
 * its channel, and prove one destination only when it is the only one that is on.
 */
export const RENEW_NOT_PROVEN_REASONS = [
  /** Its engine was not read again after the switch. */
  'engine_not_read',
  /** Its channel, or the connector itself, does not run: a person stopped or paused it. */
  'not_running',
  /** Errors were counted between the approval of the switch and the first reading after it. */
  'errors_while_switching',
  /** A counter went down: what was counted before is not known any more. */
  'counter_reset',
  /** More messages wait in its queue than before. */
  'queue_grew',
  /** More than one destination of its channel is on, and the gateway gives no counts of each. */
  'several_destinations',
  /** The connector is not a destination that is known to be on: nothing counts it. */
  'not_measured',
  /** Messages came in and every one was filtered: none reached the listener. */
  'only_filtered',
  'nothing_sent',
] as const satisfies readonly FixJobCode[];
export type RenewNotProvenReason = (typeof RENEW_NOT_PROVEN_REASONS)[number];

/** The name of an entry in a certificate store, as the engine has it. */
const Alias = z.string().min(1).max(255);

/** One end of a job: ids and the connector's number in its channel. */
export const FixJobEndSchema = z.strictObject({
  engine_id: Uuid,
  channel_row_id: Uuid,
  meta_data_id: z.number().int().min(0),
  revision: z.number().int().min(0),
});
export type FixJobEnd = z.infer<typeof FixJobEndSchema>;

export const FixJobStepSchema = z.strictObject({
  id: Uuid,
  number: z.number().int().min(1).max(200),
  kind: Code,
  put_back: z.boolean(),
  engine_id: Uuid,
  channel_row_id: Uuid.nullable(),
  tool: z.enum(FIX_STEP_TOOLS).nullable(),
  state: z.enum(FIX_STEP_STATES),
  command_id: Uuid.nullable(),
  answer_code: Code.nullable(),
  issued_at: Time.nullable(),
  finished_at: Time.nullable(),
});
export type FixJobStep = z.infer<typeof FixJobStepSchema>;

export const FixJobSchema = z.strictObject({
  id: Uuid,
  kind: z.enum(FIX_JOB_KINDS),
  state: z.enum(FIX_JOB_STATES),
  direction: z.enum(FIX_JOB_DIRECTIONS),
  /** For `secure_connection`: the receiver, which is switched first. */
  end: FixJobEndSchema,
  /** For `secure_connection`: the sender. */
  other_end: FixJobEndSchema.nullable(),
  shown_digest: Digest,
  /**
   * An agent's proposal to secure a connection: the certificate the receiver would present
   * and the name the sender's engine would trust it under. With the two ends this is the
   * whole choice, and its digest is `shown_digest`. Names and a public fingerprint, never a
   * certificate body. Null for every other job.
   */
  proposed: z
    .strictObject({
      certificate: z.strictObject({ alias: Alias, fingerprint: Digest }),
      trusted_alias: Alias,
    })
    .nullable(),
  /**
   * An agent's proposal to renew a certificate: the certificate, of the store of `end`'s
   * engine, and the name the new one is trusted under beside it. `certificate_id`: the stored
   * certificate that is this one now; null when the store no longer holds it, and then the
   * proposal can only be declined. Null for every other job.
   */
  proposed_renewal: z
    .strictObject({
      certificate: z.strictObject({ alias: Alias, fingerprint: Digest }),
      certificate_id: Uuid.nullable(),
      new_alias: z.string().min(1).max(64),
    })
    .nullable(),
  proposed_by_agent_id: Uuid.nullable(),
  opened_by_user_id: Uuid.nullable(),
  confirmed_by_user_id: Uuid.nullable(),
  /** The words of whoever began the job: of the agent, for a proposal. */
  reason: z.string().min(1).max(500).nullable(),
  /** The words of the person who approved an agent's proposal, when they gave any. */
  approval_reason: z.string().min(1).max(500).nullable(),
  approval_reference: z.string().min(1).max(200).nullable(),
  end_code: Code.nullable(),
  settled_by_user_id: Uuid.nullable(),
  settled_at: Time.nullable(),
  created_at: Time,
  confirmed_at: Time.nullable(),
  finished_at: Time.nullable(),
  /**
   * The sender's channel is paused by this job and was not let run again (also in
   * `needs_person` and after a put-back that failed), and since when. Null otherwise.
   * `certain: false`: the result of the pause, or of letting it run again, is not known, so
   * the channel MAY be paused.
   */
  paused_by_job: z
    .strictObject({ channel_row_id: Uuid, since: Time, certain: z.literal(false).optional() })
    .nullable(),
  /**
   * Only in `put_back_failed`, and only when there is one: a trusted certificate this job
   * brought to an engine and did not take away again. `certain: false`: it may be there.
   */
  trusted_left: z
    .array(z.strictObject({ engine_id: Uuid, alias: Alias, certain: z.literal(false).optional() }))
    .max(200)
    .optional(),
  /**
   * Only in a renewal that waits with `senders_idle`: every sender that is not proven, and
   * why. One question for the whole job.
   */
  not_proven: z
    .array(
      z.strictObject({
        channel_row_id: Uuid,
        meta_data_id: z.number().int().min(0),
        reason: z.enum(RENEW_NOT_PROVEN_REASONS),
      }),
    )
    .max(200)
    .optional(),
  steps: z.array(FixJobStepSchema).max(200),
});
export type FixJob = z.infer<typeof FixJobSchema>;

/** The key of a fix_put_back_failed alert (0171): one per job, on the engine of the first side that could not be put back. */
export const fixPutBackFailedKey = (engineId: string, jobId: string): string =>
  `fix_put_back_failed:${engineId}:${jobId}`;

// ---------------------------------------------------------------------------------------
// Securing a connection whose two ends Fivo manages (design.md, "Securing, both ends
// managed"). Ids, aliases, fingerprints, fixed words: no definition and no certificate body.
// ---------------------------------------------------------------------------------------

/** How long the sender is watched after its switch, and how old a handshake may be. */
export const SECURE_WATCH_SECONDS = 120;
/** How long the test waits for a handshake seen after the sender's switch. */
export const SECURE_TEST_WAIT_SECONDS = 600;

/** A field of a step's command that is not known at the confirmation, and where it comes from. */
export const FixStepLaterSchema = z.strictObject({
  step: z.number().int().min(1).max(200),
  field: z.enum([FIX_STEP_CARRIED_ARGUMENT]),
  from_step: z.number().int().min(1).max(200),
});
export type FixStepLater = z.infer<typeof FixStepLaterSchema>;

/** What a person (or an agent's proposal) names: the two connectors and the certificate. */
export const SecureConnectionChoiceSchema = z.strictObject({
  receiver: z.strictObject({
    engine_id: Uuid,
    channel_row_id: Uuid,
    meta_data_id: z.number().int().min(0),
  }),
  sender: z.strictObject({
    engine_id: Uuid,
    channel_row_id: Uuid,
    meta_data_id: z.number().int().min(0),
  }),
  /** The certificate the receiver presents: of the receiver's local store. */
  certificate: z.strictObject({ alias: Alias, fingerprint: Digest }),
  /** The alias the sender's engine trusts it under (given a new entry when it is imported). */
  trusted_alias: Alias,
});
export type SecureConnectionChoice = z.infer<typeof SecureConnectionChoiceSchema>;

/** What a person sends for a preview: the choice and their own fresh backup of each channel. */
export const SecureConnectionRequestSchema = z.strictObject({
  choice: SecureConnectionChoiceSchema,
  receiverBackupId: Uuid,
  senderBackupId: Uuid,
  reason: z.string().min(1).max(500).nullable().optional(),
  /** The reference of the customer's written approval (D-51). */
  approvalReference: z.string().max(160).nullable().optional(),
  /** An agent's proposal that this person approves. */
  jobId: Uuid.optional(),
  /**
   * The person's explicit yes to "a sender outside Fivo's engines may still send in clear
   * and would be refused". Needed at the confirmation when the preview says
   * `outsideSendersPossible`; part of the digest and of the audit row.
   */
  outsideSendersConfirmed: z.boolean().optional(),
});
export type SecureConnectionRequest = z.infer<typeof SecureConnectionRequestSchema>;

/** The confirmation: the same values and the digest of what the preview showed. */
export const SecureConnectionConfirmSchema = SecureConnectionRequestSchema.extend({
  confirmDigest: Digest,
});

const MapName = z.string().max(255).nullable();
/** A sender of the map: ids, and names for a reader who reads its engine. */
export const SecureConnectionOtherSenderSchema = z.strictObject({
  engineId: Uuid,
  engineName: MapName,
  channelRowId: Uuid,
  channelName: MapName,
  metaDataId: z.number().int().min(0).nullable(),
  connectorName: MapName,
});
export type SecureConnectionOtherSender = z.infer<typeof SecureConnectionOtherSenderSchema>;

/** When messages of a partner could fail because of the fix. */
export const SECURE_PARTNER_MESSAGES = [
  'none',
  /** A partner sends to a listener of the sender's channel, which is paused meanwhile. */
  'may_fail_while_paused',
  /** A partner sends to a listener of a channel that restarts: for that moment. */
  'may_fail_during_restart',
  /** A partner that still sends in clear to the receiver's listener is refused from the switch on. */
  'may_fail_after_switch',
] as const;

/** What feeds one of the two channels, apart from the connection itself. */
export const SecureConnectionFeedSchema = z.strictObject({
  side: z.enum(['sender', 'receiver']),
  engineId: Uuid,
  channelRowId: Uuid,
  channelName: MapName,
  /** What the fix does to this channel: paused meanwhile (the sender, queue off) or restarted. */
  effect: z.enum(['paused', 'restarted']),
  /** Channels of the map that send to it. */
  channels: z.array(SecureConnectionOtherSenderSchema).max(2000),
  /** Listeners of this channel that no sender Fivo knows points at: a partner may send to them. */
  outsideListeners: z
    .array(
      z.strictObject({
        metaDataId: z.number().int().min(0).nullable(),
        connectorName: MapName,
        transport: MapName,
      }),
    )
    .max(2000),
  /** The channel may be fed in code: the list may not be all. */
  linksMayBeIncomplete: z.boolean(),
  partnerMessages: z.enum(SECURE_PARTNER_MESSAGES),
});
export type SecureConnectionFeed = z.infer<typeof SecureConnectionFeedSchema>;

/** What the Topology map says about the two ends of a fix (fix round 2: e, f, g). */
export const SecureConnectionMapFactsSchema = z.strictObject({
  /** The rule of the map the connection rests on, and whether it is certain or likely. */
  rule: z.enum(TOPOLOGY_CONNECTION_RULES),
  certainty: z.enum(TOPOLOGY_CERTAINTIES),
  /** Other senders to the same listener that are switched off: they do not stop the fix. */
  otherSendersOff: z.array(SecureConnectionOtherSenderSchema).max(2000),
  /**
   * Fivo cannot know a sender outside its engines. False only for a listener bound to the
   * local machine. True: the confirmation needs the person's explicit yes.
   */
  outsideSendersPossible: z.boolean(),
  /**
   * Senders on the engines of this organization that cannot be matched to a listener, so
   * Fivo does not know whether they send to this one: counted, never named.
   */
  sendersNotMatched: z.strictObject({
    /** Senders that are on whose address is a variable. */
    variableAddress: z.number().int().min(0),
    /** Channels that are on and may send from code (a JavaScript connector or step). */
    inCode: z.number().int().min(0),
    /** Not every engine of the organization was counted. */
    enginesCut: z.boolean(),
    /** A cap of the map's readers was reached: a sender may be missing. */
    mapCut: z.boolean(),
  }),
  feeds: z.array(SecureConnectionFeedSchema).max(2),
});
export type SecureConnectionMapFacts = z.infer<typeof SecureConnectionMapFactsSchema>;

/**
 * The answer of a refusal `other_senders` (409): each other sender that is on and that the
 * caller reads, and how many more are on engines the caller does not read.
 */
export const SecureConnectionOtherSendersRefusalSchema = z.strictObject({
  error: z.literal('conflict'),
  reason: z.literal('other_senders'),
  otherSenders: z.array(SecureConnectionOtherSenderSchema).max(2000),
  otherSendersNotReadable: z.number().int().min(0),
});
export type SecureConnectionOtherSendersRefusal = z.infer<
  typeof SecureConnectionOtherSendersRefusalSchema
>;

export const FixJobParamsSchema = z.object({ orgId: Uuid, jobId: Uuid });
export const EngineFixJobsParamsSchema = z.object({ orgId: Uuid, engineId: Uuid });
export const FixJobResponseSchema = z.strictObject({ job: FixJobSchema });
export type FixJobResponse = z.infer<typeof FixJobResponseSchema>;
export const FixJobsResponseSchema = z.strictObject({ jobs: z.array(FixJobSchema).max(100) });
export type FixJobsResponse = z.infer<typeof FixJobsResponseSchema>;
export const FixJobStartedSchema = z.strictObject({ id: Uuid });

/** "Read the engine again": the person's own fresh backup of each channel of the job. */
export const FixJobReadAgainRequestSchema = z.strictObject({
  backups: z
    .array(z.strictObject({ channelRowId: Uuid, backupId: Uuid }))
    .min(1)
    // A connection has two channels; a renewal as many as trust the certificate.
    .max(200),
});
const Reading = z.enum(FIX_READINGS);
export const FixJobReadAgainResponseSchema = z.strictObject({
  steps: z.array(z.strictObject({ step: z.number().int().min(1), result: Reading })).max(200),
  sides: z.array(z.strictObject({ engineId: Uuid, channelRowId: Uuid, result: Reading })).max(200),
  /** A job that could not be put back was closed by this read. */
  settled: z.boolean(),
  job: FixJobSchema,
});
export type FixJobReadAgainResponse = z.infer<typeof FixJobReadAgainResponseSchema>;

// ---------------------------------------------------------------------------------------
// Renewing a certificate in the safe order (M35 F3a; openspec/changes/
// topology-renew-safe-order, design.md). Ids, names a reader may read, aliases,
// fingerprints, fixed words and counts: no definition and no certificate body.
// ---------------------------------------------------------------------------------------

/** How many steps a job may have (0171, fix_job_steps.number). */
export const FIX_JOB_MAX_STEPS = 200;
/** How long a sender is watched after the switch. */
export const RENEW_WATCH_SECONDS = 120;
/**
 * What a planned step names while the new certificate does not exist yet. The worker puts
 * the renewal's own fingerprint in its place before the command is written; a step that
 * still holds this value is never issued, and no certificate has it.
 */
export const RENEW_LATER_FINGERPRINT = '0'.repeat(64);
/** The steps that take the old trust away: one that fails is left, never put back. */
export const RENEW_DROP_STEP_KINDS = ['backup_before_drop', 'drop_old', 'remove_old'] as const;

/** A connector, by ids, with names for a reader who reads its engine. */
export const RenewEndSchema = z.strictObject({
  engineId: Uuid,
  engineName: MapName,
  channelRowId: Uuid,
  channelName: MapName,
  metaDataId: z.number().int().min(0),
  connectorName: MapName,
});
export type RenewEnd = z.infer<typeof RenewEndSchema>;

/** A connector that names an entry with the certificate's fingerprint as trusted. */
export const RenewTrustingEndSchema = RenewEndSchema.extend({
  /** The alias of that entry on its engine. */
  alias: Alias,
  /** On the presenter's own engine: the installer rewrites that entry itself. */
  sameEngine: z.boolean(),
  /** Its channel or the connector is switched off: it can never be proven by a message. */
  enabled: z.boolean(),
});
export type RenewTrustingEnd = z.infer<typeof RenewTrustingEndSchema>;

export const RENEW_NOT_KNOWN_REASONS = [
  /** The connector trusts more aliases than Fivo stores (`trusted_cut`). */
  'list_cut',
  /** The engine was not read within its time limit: what is stored may be old. */
  'facts_old',
  /** The security settings of the connector were never read, or not in a known shape. */
  'not_read',
  /** It trusts a name with no stored certificate behind it: that may be this certificate. */
  'alias_unknown',
] as const;
export type RenewNotKnownReason = (typeof RENEW_NOT_KNOWN_REASONS)[number];

export const TrustingEndsSchema = z.strictObject({
  certificate: z.strictObject({
    id: Uuid,
    engineId: Uuid,
    alias: Alias,
    fingerprint: Digest,
    notAfter: Time.nullable(),
  }),
  /** The connectors that present the certificate. */
  presenters: z.array(RenewEndSchema.extend({ side: z.enum(['server', 'client']) })).max(2000),
  ends: z.array(RenewTrustingEndSchema).max(2000),
  /** Senders to a presenting listener that need no change, and why. */
  noChange: z
    .array(RenewEndSchema.extend({ reason: z.enum(['system_store', 'checks_nothing']) }))
    .max(2000),
  /** What Fivo does not know: named where the reader reads the engine, else a number. */
  notKnown: z.strictObject({
    connectors: z
      .array(RenewEndSchema.extend({ reason: z.enum(RENEW_NOT_KNOWN_REASONS) }))
      .max(2000),
    /** Engines of this organization the reader does not read. */
    enginesNotReadable: z.number().int().min(0),
    /** A sender outside Fivo's engines can reach a presenting listener. */
    outsideSendersPossible: z.boolean(),
  }),
});
export type TrustingEnds = z.infer<typeof TrustingEndsSchema>;

export const RenewCertificateChoiceSchema = z.strictObject({
  engineId: Uuid,
  certificateId: Uuid,
  /** The alias the new certificate is trusted under beside the old one, on each engine. */
  newAlias: z.string().min(1).max(64),
});
export type RenewCertificateChoice = z.infer<typeof RenewCertificateChoiceSchema>;

/**
 * A name for the new trusted entry: the old one with the month, which no later one repeats.
 * `n`: the next one to try when that is taken.
 */
export function renewTrustedAlias(alias: string, today: Date, n = 1): string {
  const month = today.toISOString().slice(0, 7);
  const base = alias.replace(/-20\d\d-\d\d(-\d+)?$/, '').replace(/[^A-Za-z0-9._-]+/g, '-');
  const end = `-${month}${n === 1 ? '' : `-${n}`}`;
  const start = base.replace(/^[^A-Za-z0-9]+/, '').slice(0, 64 - end.length) || 'renewed';
  return `${start}${end}`;
}

export const RenewTrustingEndsRequestSchema = z.strictObject({
  engineId: Uuid,
  certificateId: Uuid,
});

/** A preview: the choice and the person's own fresh backup of each trusting channel. */
export const RenewCertificateRequestSchema = z.strictObject({
  choice: RenewCertificateChoiceSchema,
  backups: z.array(z.strictObject({ channelRowId: Uuid, backupId: Uuid })).max(200),
  reason: z.string().min(1).max(500).nullable().optional(),
  /** The reference of the customer's written approval (D-51). */
  approvalReference: z.string().max(160).nullable().optional(),
  /** An agent's proposal that this person approves. */
  jobId: Uuid.optional(),
  /** The explicit yes to the ends Fivo does not know, needed when the preview names any. */
  notKnownConfirmed: z.boolean().optional(),
});
export type RenewCertificateRequest = z.infer<typeof RenewCertificateRequestSchema>;
export const RenewCertificateConfirmSchema = RenewCertificateRequestSchema.extend({
  confirmDigest: Digest,
});

const TrustList = z.array(z.strictObject({ alias: Alias, fingerprint: Digest.nullable() })).max(10);
export const RenewCertificatePreviewSchema = z.strictObject({
  trusting: TrustingEndsSchema,
  /** Old and new trusted list of each; a null fingerprint is the new certificate's. */
  connectors: z
    .array(
      z.strictObject({
        end: RenewTrustingEndSchema,
        revision: z.number().int().min(0),
        before: TrustList,
        during: TrustList,
        after: TrustList,
      }),
    )
    .max(200),
  /** Each channel that restarts, how often, and what feeds it. */
  restarts: z
    .array(
      z.strictObject({
        engineId: Uuid,
        channelRowId: Uuid,
        channelName: MapName,
        times: z.number().int().min(1),
        feeders: z.array(SecureConnectionOtherSenderSchema).max(2000),
        /** Something outside Fivo's engines may feed it, or the map may not know all. */
        moreMayFeed: z.boolean(),
      }),
    )
    .max(500),
  notKnownNeedsYes: z.boolean(),
  approvalNeeded: z.boolean(),
  steps: z
    .array(
      z.strictObject({
        number: z.number().int().min(1).max(FIX_JOB_MAX_STEPS),
        kind: z.enum(FIX_STEP_KINDS),
        engineId: Uuid,
        channelRowId: Uuid.nullable(),
        tool: z.enum(FIX_STEP_TOOLS).nullable(),
      }),
    )
    .max(FIX_JOB_MAX_STEPS),
  shownDigest: Digest,
  confirmDigest: Digest,
});
export type RenewCertificatePreview = z.infer<typeof RenewCertificatePreviewSchema>;

/** The answer of a refusal `too_many_trusting` (409): the number, so nothing is cut in silence. */
export const RenewTooManyTrustingRefusalSchema = z.strictObject({
  error: z.literal('conflict'),
  reason: z.literal('too_many_trusting'),
  connectors: z.number().int().min(1),
  steps: z.number().int().min(1),
  mostSteps: z.number().int().min(1),
});

/** "Remove the old trust anyway", for exactly these connectors. */
export const RenewRemoveOldTrustSchema = z.strictObject({
  connectors: z
    .array(z.strictObject({ channelRowId: Uuid, metaDataId: z.number().int().min(0) }))
    .min(1)
    .max(200),
});
