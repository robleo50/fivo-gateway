import { z } from 'zod';

// M12 A1 (docs/design/m12-gateway-reconciliation.md, section A): what is wrong with a gateway
// row and what to do next. The codes, their order, the feature minimums and the limits the
// labels are computed from. The computing itself is `classifyGateway` in packages/domain;
// a label is worked out when it is read and never stored.

/**
 * The first gateway release that carries each feature the hub relies on, oldest first. A
 * linked gateway below the highest of them is labelled `below_minimum`. C adds the goodbye
 * release and D the recovery release.
 */
export const GATEWAY_FEATURE_MINIMUMS = [
  /** Knows `issued_by: system` (M11 IS1b). */
  { feature: 'system_issuer', version: '0.1.6' },
  /** Says goodbye on uninstall (`fivo-gateway goodbye`, M12 C). */
  { feature: 'goodbye', version: '0.1.7' },
  /** Recovers an expired certificate by proof of its key (M12 D): gateway-v0.1.8. */
  { feature: 'recover', version: '0.1.8' },
  /** Sends the certificate pass (`certificates` frame, M13 CC3): gateway-v0.1.10. */
  { feature: 'certificates', version: '0.1.10' },
  /** Runs the TLS handshake probe (`tls_probes` frame, M13 CC2): the same release. */
  { feature: 'tls_probe', version: '0.1.10' },
  /** Runs the engine access pass (`access` frame, M13 CC4): the same release. */
  { feature: 'access', version: '0.1.10' },
  /**
   * Knows the `certificate.*` commands (M15): gateway-v0.1.18, the release the M15 gate
   * publishes (the M18 gate published 0.1.17). Set by task 6.8 of
   * openspec/changes/m15-self-signed-cert-renewal; until then it was a version no gateway
   * has. Below it no renewal is opened and no certificate command is sent to the gateway.
   */
  { feature: 'cert_renewal', version: '0.1.18' },
  /**
   * Knows the read `read.message_list` (M20 U6): gateway-v0.1.21, the release the M20 gate 1
   * merge publishes (set by task 4.1 of openspec/changes/m20-channel-definition-read). Below
   * it the hub refuses the read as `gateway_too_old`.
   */
  { feature: 'message_list', version: '0.1.21' },
  /**
   * Answers `read.channel_definition` (M20 U3a): the same release, gateway-v0.1.21. Below it
   * the hub refuses the read as `gateway_too_old`.
   */
  { feature: 'channel_definition', version: '0.1.21' },
  /**
   * Answers `read.message_content` and `read.message_attachment` in their M20 U7a form, and
   * the content search fields of `read.message_list` (D-178). gateway-v0.1.27, the
   * release the third M20 gate publishes: below it the hub puts `message_content` into no
   * gateway's config and sends no content read, attachment read or content search.
   * The plain list keeps
   * working on 0.1.21.
   */
  { feature: 'message_content', version: '0.1.27' },
  /**
   * Knows the config switch `lifecycle_events` and sends `lifecycle` in the access pass (M20,
   * m20-engine-lifecycle): gateway-v0.1.23, the release the M20 gate 2 merge publishes (set by
   * task 7.1 of that change; gate 1b published 0.1.22 without it). Below it the hub leaves
   * the switch out of the config.
   */
  { feature: 'lifecycle_events', version: '0.1.23' },
  /**
   * Takes a person's save of a channel (M20 U5a): `channel.update` with `restore_masks`,
   * the mask restore on the gateway: gateway-v0.1.27, M20 gate 3. A gateway without it does
   * not know `restore_masks`, so below it no save is issued (`gateway_too_old`).
   */
  { feature: 'channel_save', version: '0.1.27' },
  /**
   * Knows the message writes of M20 U7b (`messages.*`: plan, reprocess, remove, remove all,
   * send): gateway-v0.1.27, M20 gate 3. Below it no message write is sent (`gateway_too_old`).
   */
  { feature: 'message_writes', version: '0.1.27' },
  /**
   * Takes a person's save of a code template, the global scripts and the configuration map,
   * and a person's rollback of a code template (M20 U8b). A gateway without it refuses those
   * commands from a person (`tool_not_allowed`), and one before the XML writes would damage
   * characters outside ASCII. gateway-v0.1.27, M20 gate 3.
   */
  { feature: 'engine_tab_save', version: '0.1.27' },
  /**
   * Takes a person's create of a channel (M20 U5c): `channel.import` with `stopped: true`, a
   * clone's masked values filled on the gateway. A gateway without it refuses the command from
   * a person (`tool_not_allowed`). gateway-v0.1.27, M20 gate 3.
   */
  { feature: 'channel_create', version: '0.1.27' },
  /**
   * Enforces the address and the certificate a login was sealed for (M23): a discovery
   * answers `address_mismatch` or `cert_mismatch` before the login is used, and a stored
   * login is not sent to an engine whose configured address differs. A gateway without it
   * ignores both locks, so the hub checks this feature first where a lock is needed.
   * gateway-v0.1.28, the release the M23 gate publishes.
   */
  { feature: 'sealed_address', version: '0.1.28' },
  /**
   * Knows `messages.import` (M20 U7c: one message of a person's confirmed import):
   * gateway-v0.1.31, the release the last M20 gate publishes (the M25 gate publishes 0.1.30
   * without it). Below it no import is sent (`gateway_too_old`).
   */
  { feature: 'message_import', version: '0.1.31' },
  /**
   * M20 U8c: knows `read.server_settings`, `backup.server_settings`, `server_settings.update`
   * and `server_settings.rollback`, and the read, backup, create, update, switch and rollback of
   * one engine alert. gateway-v0.1.31, the last M20 gate. Below it the hub sends none of them
   * (`gateway_too_old`) and both views stay read only.
   */
  { feature: 'engine_alert_settings_save', version: '0.1.31' },
  /**
   * Knows the config switch `deployment_facts` and sends the `deployments` frame (M17 F1,
   * gateway half): gateway-v0.1.18. Proved from the public release tags on 2026-12-23
   * (m27-deploy-facts): the tree of gateway-v0.1.17 has neither the key in
   * `engineConfigSchema` nor the tracker, the tree of gateway-v0.1.18 has both. Below it the
   * hub leaves the switch out of the config.
   */
  { feature: 'deployment_facts', version: '0.1.18' },
  /**
   * Knows the config switch `lifetime_counters` and sends the `lifetime_*` fields of a channel
   * state (M27 U6): gateway-v0.1.34, the release that gate published. Proved from the public
   * release tags on 2026-12-23: gateway-v0.1.33 lacks the key, gateway-v0.1.34 has it. Below
   * it the hub leaves the switch out of the config, whose strict schema would refuse it.
   */
  { feature: 'lifetime_counters', version: '0.1.34' },
  /**
   * Runs `certificate.create` (M29 C3a: a new self-signed certificate in the engine's local
   * store): gateway-v0.1.40, the release the M29 gate of C2 and C3a publishes (the newest
   * public tag before it is gateway-v0.1.39). Below it the hub never sends the command.
   */
  { feature: 'cert_create', version: '0.1.40' },
  /**
   * M30 L1: runs the agent data filter (safe-view.ts) on every read an agent issued, before
   * the answer leaves the customer network, and puts hidden text back on an agent's save of
   * the global scripts and the configuration map. Below it the hub sends no agent's read whose
   * answer holds free text (`gateway_too_old`): the api's own filter would hide the text from
   * the agent, but it would have left the customer network unfiltered. gateway-v0.1.41, the
   * release the M30 gate of L1 publishes (the newest public tag before it is gateway-v0.1.40).
   */
  { feature: 'agent_data_filter', version: '0.1.41' },
  /**
   * Runs `certificate.assign` (M29 C3b: a person assigns a certificate to a connector, with
   * redeploy, check and roll back in one command): gateway-v0.1.42, the release the M29 gate
   * of C3b publishes (the newest public tag before it is gateway-v0.1.41). Below it the hub
   * never sends the command.
   */
  { feature: 'cert_assign', version: '0.1.42' },
  /**
   * Knows the config switch `certificate_alias_facts` and sends `server_certificate_alias`
   * with each listener connector of the inventory sync (M29 C3c): gateway-v0.1.44, the
   * release the M29 gate of C3c and C4 publishes (the newest public tag before it is
   * gateway-v0.1.43, read on 2026-12-25). Below it the hub leaves the switch out of the
   * config, whose strict schema would refuse it.
   */
  { feature: 'cert_alias_facts', version: '0.1.44' },
  /**
   * Runs the commands of M29 C4 (CA-signed certificates by hand): `certificate.request`,
   * `certificate.cancel_request`, `certificate.install_signed`, `certificate.import_keyed`,
   * `certificate.import_trusted`, `certificate.remove` and `certificate.undo_remove`:
   * gateway-v0.1.44, the release the M29 gate of C3c and C4 publishes (the newest public tag
   * before it is gateway-v0.1.43). Below it the hub never sends them (`gateway_too_old`).
   */
  { feature: 'cert_by_hand', version: '0.1.44' },
  /**
   * M30 L3 (openspec/changes/m30-engine-database): reads the engine's own PostgreSQL database
   * with fixed queries and a login limited to the health columns (the `database` profile of an engine's
   * config, the `engine_database` frame): gateway-v0.1.45, the release the M30 gate of L3, L4a
   * and the change check publishes (the newest public tag before it is gateway-v0.1.44, the
   * release of the M29 gate). Below it the hub sends no profile, whose key the strict config
   * schema of an older gateway would refuse.
   */
  { feature: 'engine_database', version: '0.1.45' },
  /**
   * M30 L4a (openspec/changes/m30-safe-view): knows `read.message_view` and
   * `read.message_trace` and keeps the stand-in table: gateway-v0.1.45, the release the M30
   * gate of L3, L4a and the change check publishes (the newest public tag before it is
   * gateway-v0.1.44). Below it the hub sends neither read (`gateway_too_old`).
   */
  { feature: 'safe_view', version: '0.1.45' },
  /**
   * M32 R1 (engine-plugin-watch): knows the config switch `engine_plugin`, the frames `plugin`,
   * `plugin_rules` and `plugin_ack` and the read `read.message_lineage`: gateway-v0.1.47, the
   * release the M32 gate publishes (gateway-v0.1.46, published by the M33 gate, does not know it). Below
   * it the hub leaves the switch out of the config, sends no rule set and no lineage read.
   */
  { feature: 'engine_plugin', version: '0.1.47' },
  /**
   * M34 T2 (connection-security-facts): knows the config switch `connection_security_facts`
   * and sends `security` with each connector of the inventory sync: gateway-v0.1.52, the
   * release the M34 gate of T2 to T4 publishes (the newest public tag before it is
   * gateway-v0.1.51, read on 2026-12-26). Below it the hub leaves the switch out of the
   * config, whose strict schema would refuse it.
   */
  { feature: 'connection_security_facts', version: '0.1.52' },
  /**
   * M38 C0b: answers `read.connector_settings` and `read.document_template`:
   * gateway-v0.1.55, the release the M38 gate of C0 publishes. Below it the hub refuses both reads as `gateway_too_old` and sends nothing.
   */
  { feature: 'connector_settings', version: '0.1.55' },
  /**
   * M35 F2a (topology-secure-connection): answers `certificate.export_public` for a
   * certificate of the engine's local store, by alias and fingerprint: gateway-v0.1.56, the
   * release gate B of M35 publishes (the M38 gate of C0 publishes 0.1.55 without it). Below it
   * the hub never sends that form of the command (`gateway_outdated`), and the form of M15 goes
   * to every gateway as before.
   */
  { feature: 'cert_public_export', version: '0.1.56' },
  /**
   * M35 F3a (topology-renew-safe-order): knows the config switch `connector_counters` and sends
   * the counts of each connector with a channel state: gateway-v0.1.56, as `cert_public_export`. Below it the hub leaves the switch out of the config, whose
   * strict schema would refuse it, and a renewal asks a person as before.
   */
  { feature: 'connector_counters', version: '0.1.56' },
  /**
   * M35 O2 (topology-script-reader): knows the config switch `code_uses` and sends the
   * `code_uses` frame. A version no gateway has: gateway-v0.1.56 carries a reader that was found
   * wrong and is redesigned (D-279), so it must never be asked. The release that carries the
   * redesigned reader sets the number.
   */
  { feature: 'code_uses', version: '999.0.0' },
  /**
   * M38 C1a (m38-ai-switch-and-channel-lock): knows `ai_channel_changes` in an engine's config
   * and refuses an agent's channel change unless it says `open`:
   * gateway-v0.1.57, the release after gate B's 0.1.56. Below it the hub leaves the key out of
   * the config, whose strict schema would refuse it, and the hub's own checks and the database
   * hold alone.
   */
  { feature: 'ai_channel_changes', version: '0.1.57' },
  /**
   * M38 C1b (m38-code-view): knows `code_view` in the signed body of an agent's command, and
   * gives an agent keyed digests: gateway-v0.1.57, as `ai_channel_changes`. Below it the hub
   * leaves the key out and every read is filtered as with a closed view.
   */
  { feature: 'agent_code_view', version: '0.1.57' },
  /**
   * M30 L6 (openspec/changes/m30-supporting-databases): takes the `databases` part of the
   * signed config and answers the four `read.database_*` reads. A version no gateway has:
   * gateway-v0.1.58 carries the code with the feature switched off
   * (supporting-databases-release.ts), so it must never be asked. The release that carries the
   * redesigned feature (openspec/changes/supporting-databases-redesign) sets the number.
   */
  { feature: 'supporting_databases', version: '999.0.0' },
  /**
   * M40 (openspec/changes/m40-database-tab): accepts a database login that may read the whole
   * database, tells what the login can do and starts a pass at once when a connection changes.
   * gateway-v0.1.65, the release the M40 gate publishes. The hub asks nothing by it: it only
   * decides the words for a person, so that nobody widens a login an older gateway refuses.
   */
  { feature: 'engine_database_read_all', version: '0.1.65' },
  /**
   * M40 slice 2: knows the recipe `disk` of `read.engine_database`. An older gateway refuses the
   * name as `bad_args`, which would read as the asker's mistake: the hub answers
   * `gateway_too_old` instead. The same release, gateway-v0.1.65.
   */
  { feature: 'engine_database_disk', version: '0.1.65' },
  /**
   * M40 slice 4 (openspec/changes/m40-pruning-limit): takes a person's change of a channel's pruning
   * limits (`channel.update` with `limits`) and knows the recipe `older_than`. An older gateway's
   * strict schemas refuse both as `bad_args`, so neither is sent there. The same
   * release, gateway-v0.1.65.
   */
  { feature: 'pruning_limit', version: '0.1.65' },
] as const satisfies readonly { feature: string; version: string }[];

/**
 * Features whose minimum is a placeholder until their release is published. They are in
 * the list above, so the hub can ask for them by name, but they are kept out of the
 * `below_minimum` label: a version no gateway has would label every linked gateway.
 * Today `code_uses` (D-279) and `supporting_databases` (M30 L6, switched off). The M40 gate gave
 * `engine_database_read_all`, `engine_database_disk` and `pruning_limit` their number, the M29 gate of C3c and C4 gave `cert_alias_facts` and `cert_by_hand` their
 * number, the M30 gate of L3 and L4a gave `engine_database` and `safe_view` theirs, the M32
 * gate gave `engine_plugin` its number, and the M34 gate of T2 to T4 gave
 * `connection_security_facts` its number, the M38 gate of C0 gave `connector_settings` its number, and gate B of M35 gave
 * `cert_public_export` and `connector_counters` theirs, and the sync of M38 with it gave
 * `ai_channel_changes` and `agent_code_view` theirs (gateway-v0.1.57).
 */
export const GATEWAY_FEATURES_NOT_RELEASED: readonly string[] = [
  'code_uses',
  'supporting_databases',
];

/** The minimums the `below_minimum` label is computed from: the released features. */
export const GATEWAY_LABEL_MINIMUMS: readonly { feature: string; version: string }[] =
  GATEWAY_FEATURE_MINIMUMS.filter(
    (entry) => !GATEWAY_FEATURES_NOT_RELEASED.includes(entry.feature),
  );

export type GatewayFeature = (typeof GATEWAY_FEATURE_MINIMUMS)[number]['feature'];

/** The first release that carries `feature`. */
export function gatewayFeatureMinimum(feature: GatewayFeature): string {
  const found = GATEWAY_FEATURE_MINIMUMS.find((entry) => entry.feature === feature);
  if (found === undefined) throw new Error(`no gateway feature minimum for ${feature}`);
  return found.version;
}

const versionParts = (text: string): [number, number, number] => {
  const found = /^(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/.exec(text);
  if (found === null) throw new Error(`not a gateway version: ${text}`);
  return [Number(found[1]), Number(found[2]), Number(found[3])];
};

/**
 * The highest version in `GATEWAY_LABEL_MINIMUMS`: a gateway at or above it has every
 * released feature.
 */
export function highestGatewayMinimum(
  minimums: readonly { feature: string; version: string }[] = GATEWAY_LABEL_MINIMUMS,
): string {
  let highest: string | undefined;
  for (const { version } of minimums) {
    if (highest === undefined) {
      versionParts(version);
      highest = version;
      continue;
    }
    const a = versionParts(version);
    const b = versionParts(highest);
    const at = a.findIndex((part, index) => part !== b[index]);
    if (at !== -1 && (a[at] as number) > (b[at] as number)) highest = version;
  }
  if (highest === undefined) throw new Error('the gateway feature minimums are empty');
  return highest;
}

/** Every label, in the order the page and the tools show them (the note's label table). */
export const GATEWAY_LABEL_CODES = [
  'enrollment_unused',
  'no_host_facts',
  /** From C: the gateway said goodbye on uninstall. Never produced before C. */
  'removed_from_host',
  'down_long',
  'cert_renewal_overdue',
  'cert_expired',
  /** From D: a recovery after expiry. Never produced before D. */
  'cert_recovered',
  'below_minimum',
  /** From E: an automatic update to the current release failed here and the rollout stopped. */
  'auto_update_stopped',
] as const;
export type GatewayLabelCode = (typeof GATEWAY_LABEL_CODES)[number];

/** The label's name as people read it. */
export const GATEWAY_LABEL_TITLES: Record<GatewayLabelCode, string> = {
  enrollment_unused: 'Never linked',
  no_host_facts: 'Never said where it runs',
  removed_from_host: 'Removed from host',
  down_long: 'Down for a while',
  cert_renewal_overdue: 'Renewal overdue',
  cert_expired: 'Certificate expired',
  cert_recovered: 'Recovered after expiry',
  below_minimum: 'Behind the hub',
  auto_update_stopped: 'Automatic updates stopped',
};

/**
 * The longest a one-time enrollment code can last, in hours (one week). `createEnrollment`
 * refuses a longer one, so a pending gateway older than this has certainly lost its code:
 * that is what `enrollment_unused` is computed from, with no read of the enrollment row.
 */
export const ENROLLMENT_MAX_TTL_HOURS = 168;

/** How long a gateway certificate lasts (the default of `signGatewayCertificate` in the api). */
export const GATEWAY_CERT_LIFETIME_DAYS = 30;
/** The gateway renews once this share of the certificate's life has passed (apps/gateway). */
export const GATEWAY_CERT_RENEW_AT = 2 / 3;
/** `cert_renewal_overdue` starts this long after the renewal point. */
export const GATEWAY_CERT_RENEWAL_GRACE_DAYS = 1;
/** An expired certificate older than this cannot be recovered (decision 7; M12 D). */
export const GATEWAY_CERT_RECOVERY_WINDOW_DAYS = 90;
/** `cert_recovered` shows for this long after a recovery (M12 D). */
export const GATEWAY_CERT_RECOVERED_SHOWN_DAYS = 7;
/**
 * `down_long`: the default cut-off, in whole days. The organization's `gateway_attention`
 * alert rule carries the cut-off in use (A2), within these bounds.
 */
export const GATEWAY_DOWN_LONG_DAYS = 7;
export const GATEWAY_DOWN_LONG_DAYS_MIN = 1;
export const GATEWAY_DOWN_LONG_DAYS_MAX = 90;
/**
 * `no_host_facts` is not given until this long after the later of the row's creation and
 * the issue of its current certificate (its activation, for a gateway that has not renewed).
 * Every gateway is active, not yet linked and without host facts in its first seconds or
 * minutes; the grace covers the install, the first link and the first proof on a slow host,
 * and a gateway that never reports is still flagged the same morning.
 */
export const GATEWAY_NEW_GRACE_MINUTES = 15;

/**
 * How long after a goodbye a link of the same gateway leaves `removed_from_host_at` alone
 * (M12 C). The uninstallers say goodbye before they stop the service, so the running
 * gateway dials once more before it is stopped; that link must not read as a reinstall.
 * A link proved, or still up, later than this clears the mark.
 */
export const GATEWAY_GOODBYE_SETTLE_SECONDS = 300;

/** M12 E: where an organization's automatic gateway rollout stands. */
export const AUTO_UPDATE_STAGES = [
  'off',
  'no_release',
  'up_to_date',
  'test_gateways',
  'other_gateways',
  'stopped',
] as const;
export type AutoUpdateStage = (typeof AUTO_UPDATE_STAGES)[number];

/** GET /orgs/:orgId/gateways/auto-update: what the Gateways page shows of it. */
export const AutoUpdateResponseSchema = z.strictObject({
  enabled: z.boolean(),
  /** True for an admin at organization or operator level. */
  canManage: z.boolean(),
  /** The release the rollout moves to (`gateway-v1.2.3`), or null. */
  targetVersion: z.string().nullable(),
  stage: z.enum(AUTO_UPDATE_STAGES),
  /** Linked gateways Fivo can update: how many run the target, of how many. */
  done: z.number().int().min(0),
  total: z.number().int().min(0),
  /** The gateway whose update failed; its name only for a reader who sees its row. */
  stoppedBecause: z
    .strictObject({ gatewayId: z.uuid(), gatewayName: z.string().nullable() })
    .nullable(),
});
export type AutoUpdateResponse = z.infer<typeof AutoUpdateResponseSchema>;

/** PUT /orgs/:orgId/gateways/auto-update: the organization's switch. People only. */
export const SetAutoUpdateRequestSchema = z.strictObject({ enabled: z.boolean() });
export type SetAutoUpdateRequest = z.infer<typeof SetAutoUpdateRequestSchema>;

/** The most characters a label's next step has. */
export const GATEWAY_LABEL_STEP_MAX = 500;

/** One label of a gateway, as the web route and `fivo_list_gateways` answer it. */
export const GatewayLabelSchema = z.strictObject({
  code: z.enum(GATEWAY_LABEL_CODES),
  /** When the label's condition became true. */
  since: z.iso.datetime(),
  /** One plain sentence or two: what a person does next. */
  nextStep: z.string().min(1).max(GATEWAY_LABEL_STEP_MAX),
  /** True when revoking the row loses nothing. Revoking stays a person's action (D-22). */
  safeToRevoke: z.boolean(),
});
export type GatewayLabelResponse = z.infer<typeof GatewayLabelSchema>;

/** The link as last recorded on the gateway's row (0040). */
export const GATEWAY_LINK_STATES = ['up', 'down', 'unknown'] as const;
export type GatewayLinkStateWord = (typeof GATEWAY_LINK_STATES)[number];
