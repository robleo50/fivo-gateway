/**
 * M30 L1: the inventory of the agent data filter. For every read command of the gateway
 * (`read.*`) and every tool of /mcp and /mcp/code: each string field the schema leaves open,
 * with the kind the filter treats it as (safe-view.ts SAFE_KINDS). A string field that is
 * not here, and that the schema does not pin to a fixed set, is hidden from agents
 * (safe-view-answer.ts), and the inventory test fails until it is listed: a new tool or a
 * new text field cannot reach an agent unlisted.
 *
 * `fixed` is for what Fivo or the engine makes from a fixed set (ids, codes, times, digests,
 * Fivo's own sentences). Text from an engine or a person is never `fixed`. The table a person
 * reads is in openspec/changes/m30-agent-data-filter/design.md.
 */
import { z } from 'zod';
import {
  CERTIFICATE_PLUGIN_STATES,
  KEYSTORE_SCAN_CODES,
  KEYSTORE_SCAN_STATES,
} from './certificates';
import { codeViewOpens } from './code-view';
import type { CodeView } from './code-view';
import { ENGINE_DATABASE_READ_INVENTORY } from './engine-database';
import { SAVED_MAPS_RELEASED } from './saved-maps-release';
import { SUPPORTING_DATABASE_INVENTORY } from './supporting-databases';
import type { ReadCommand } from './engine-reads';
import { readResultSchemas } from './engine-reads';
import type { SafeKind } from './safe-view';
import { safeAnswer, safeScope, stringLeaves } from './safe-view-answer';
import type { FixedWords, Leaf, SafeAnswer, SafeScope } from './safe-view-answer';

type Listed = Partial<Record<SafeKind, readonly string[]>>;

/** The inventory of a read as its tool answers it, under `result`. */
const prefixed = (listed: Readonly<Record<string, readonly string[]>>): Listed =>
  Object.fromEntries(
    Object.entries(listed).map(([kind, paths]) => [kind, paths.map((path) => `result.${path}`)]),
  );

/**
 * M35 step 5: the map of a past day (`savedMap`) is the live map without the facts of now: each
 * path of it is treated as the same path of the live map.
 */
const withSavedMap = (listed: Listed): Listed => {
  if (!SAVED_MAPS_RELEASED) return listed;
  const ofNow = /^map\.code\.|\.facts\.|\.openJob\.|^map\.channels\[\]\.state$/;
  const own: Listed = {
    fixed: [
      'savedMap.day',
      'savedMap.engineId',
      'savedMap.mapDay',
      'savedMap.mapSha256',
      'savedMap.nearest.after',
      'savedMap.nearest.before',
      'savedMap.note',
      'savedMap.paths.list[].steps[]',
      'savedMap.sentence',
      'savedMap.rowSha256',
      'savedMap.timeZone',
    ],
  };
  return Object.fromEntries(
    Object.entries(listed).map(([kind, paths]) => [
      kind,
      [
        ...paths,
        ...(own[kind as SafeKind] ?? []),
        ...paths
          .filter((path) => path.startsWith('map.') && !ofNow.test(path))
          .map((path) => `savedMap.${path}`),
      ],
    ]),
  );
};

const LISTED: Readonly<Record<string, Listed>> = {
  fivo_abort_run: {
    fixed: [
      'finishedAt',
      'planId',
      'runId',
      'startedAt',
      'steps[].channelRowId',
      'steps[].commandId',
      'steps[].commandStatus',
      'steps[].engineId',
      'steps[].explanation',
      'steps[].tool',
      'summary',
    ],
    text: ['steps[].resultSummary'],
  },
  fivo_acknowledge_alert: {
    fixed: ['alertId', 'summary'],
  },
  fivo_add_engine: {
    fixed: [
      'commandId',
      'deadlineAt',
      'engineId',
      'expiresAt',
      'gatewayId',
      'organizationId',
      'sealingPublicKey',
      'summary',
    ],
  },
  fivo_alert_history: {
    fixed: [
      'alerts[].channelRowId',
      'alerts[].checkId',
      'alerts[].engineId',
      'alerts[].findingId',
      'alerts[].gatewayId',
      'alerts[].id',
      'nextCursor',
    ],
    name: ['alerts[].channelName', 'alerts[].engineName', 'alerts[].gatewayName'],
    label: ['alerts[].observed.{key}'],
    text: ['alerts[].resolveReason'],
  },
  fivo_analyze_channel: {
    label: ['commandId', 'engineId', 'result.channel_id'],
  },
  fivo_asset_inventory: {
    fixed: [
      'channels[].engineId',
      'channels[].group.id',
      'channels[].id',
      'channels[].openProposal.id',
      'channels[].openProposal.proposedByAgentId',
      'channels[].ownerId',
      'engines[].id',
      'engines[].ownerId',
      'nextCursor',
    ],
    name: ['channels[].group.name', 'channels[].name', 'engines[].name'],
    product: ['engines[].product'],
    version: ['engines[].version'],
  },
  fivo_assign_certificate: {
    // The aliases of the connector's settings are names a person gave in the engine.
    fixed: [
      'backupId',
      'channelRowId',
      'commandId',
      'deadlineAt',
      'engineId',
      'nextStep',
      'summary',
    ],
    name: [
      'after.clientCertificate',
      'after.serverCertificate',
      'after.trustedCertificates[]',
      'before.clientCertificate',
      'before.serverCertificate',
      'before.trustedCertificates[]',
    ],
  },
  fivo_backup_channel: {
    fixed: ['backupId', 'commandId', 'createdAt', 'summary'],
  },
  fivo_backup_code_template: {
    fixed: ['backupId', 'commandId', 'createdAt', 'summary'],
  },
  fivo_certificate_overview: {
    fixed: [
      'needsAttention[].certificateId',
      'needsAttention[].engineId',
      'needsAttention[].openCreationId',
      'needsAttention[].openRenewalId',
      'presentedCertificates.entries[].assignedFingerprint',
      'presentedCertificates.entries[].channelRowId',
      'presentedCertificates.entries[].connectorId',
      'presentedCertificates.entries[].engineId',
      'presentedCertificates.entries[].presentedFingerprint',
      'presentedCertificates.entries[].probedAt',
    ],
    name: ['needsAttention[].alias', 'presentedCertificates.entries[].alias'],
  },
  fivo_certificate_inventory: {
    algorithm: ['certificates[].keyAlgorithm', 'certificates[].signatureAlgorithm'],
    fixed: [
      'certificates[].engineId',
      'certificates[].fingerprintSha256',
      'certificates[].id',
      'nextCursor',
    ],
    name: ['certificates[].alias'],
    label: ['certificates[].channelIds[]'],
    host: ['certificates[].issuer', 'certificates[].sanDns[]', 'certificates[].subject'],
  },
  fivo_channel_history: {
    fixed: ['channel.engineId', 'channel.id', 'nextCursor'],
    name: ['channel.name'],
    state: ['transitions[].fromState', 'transitions[].toState'],
  },
  fivo_channel_statistics: {
    fixed: ['channels[].engineId', 'channels[].id', 'nextCursor'],
    name: ['channels[].name'],
    state: ['channels[].state'],
  },
  fivo_clear_statistics: {
    fixed: [
      'backupId',
      'channelRowId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_compare_backups: {
    fixed: [
      'after.agentOwnerUserId',
      'after.backupId',
      'after.channelRowId',
      'after.codeTemplateId',
      'after.commandId',
      'after.createdAt',
      'after.createdByAgentId',
      'after.createdByServiceId',
      'after.createdByUserId',
      'after.engineId',
      'after.kind',
      'before.agentOwnerUserId',
      'before.backupId',
      'before.channelRowId',
      'before.codeTemplateId',
      'before.commandId',
      'before.createdAt',
      'before.createdByAgentId',
      'before.createdByServiceId',
      'before.createdByUserId',
      'before.engineId',
      'before.kind',
    ],
    label: ['comparison.{key}'],
    text: ['after.reason', 'before.reason', 'comparison.{}'],
  },
  fivo_compliance_check: {
    fixed: [
      'areas[].notReported[]',
      'engineId',
      'topFindings[].checkId',
      'topFindings[].engineId',
      'topFindings[].hipaa',
      'topFindings[].id',
      'topFindings[].remediationOwnerId',
      'topFindings[].rules[].appliesTo',
      'topFindings[].rules[].name',
      'topFindings[].rules[].ruleId',
      'topFindings[].rules[].section',
      'topFindings[].rules[].statusCheckedOn',
    ],
    label: ['topFindings[].evidence.{key}', 'topFindings[].targetId'],
    text: ['topFindings[].evidence.{}', 'topFindings[].evidence.{}[]'],
  },
  fivo_count_messages: {
    label: ['commandId', 'engineId', 'result.channel_id'],
  },
  fivo_deploy_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_engine_access_audit: {
    fixed: [
      'engineId',
      'failedLoginRuns[].day',
      'findings[].checkId',
      'findings[].engineId',
      'findings[].hipaa',
      'findings[].id',
      'findings[].remediationOwnerId',
      'findings[].rules[].appliesTo',
      'findings[].rules[].name',
      'findings[].rules[].ruleId',
      'findings[].rules[].section',
      'findings[].rules[].statusCheckedOn',
      'users[].id',
    ],
    name: ['messageAccess[].channelName'],
    label: [
      'counts.byUser[].username',
      'failedLoginRuns[].username',
      'findings[].evidence.{key}',
      'findings[].targetId',
      'messageAccess[].channelId',
      'messageAccess[].username',
      'users[].firstName',
      'users[].lastName',
      'users[].username',
    ],
    host: ['failedLoginRuns[].ipAddress'],
    text: ['findings[].evidence.{}', 'findings[].evidence.{}[]', 'users[].roleText'],
  },
  // M30 L3: ids, numbers, times and fixed words only; the next step is Fivo's own text. M40: so
  // are the sentences of what needs attention and of the pruner's rule; days, and a drive's digest.
  fivo_engine_database: {
    fixed: [
      'attention[].says',
      'channels[].contentBytesBeforeDay',
      'channels[].growthKnownFrom',
      'channels[].storedBytesBeforeDay',
      'connection.nextStep',
      'disk.drives[].drive',
      'disk.drives[].full.knownFrom',
      'disk.full.knownFrom',
      'disk.fullDrive',
      'missing[].knownFrom',
      'pass.recipes.{}.data.{key}',
      'pass.recipes.{}.sqlstate',
      'pass.sqlstate',
      'prunerRule',
      'size.days30.beforeDay',
      'size.days30.knownFrom',
      'size.days7.beforeDay',
      'size.days7.knownFrom',
    ],
  },
  // M30 L6: the names are the ones an admin gave or confirmed; the words are those of confirmed
  // code columns. No address and no login is in the answer.
  fivo_list_supporting_databases: {
    fixed: ['channelsNote', 'databases[].nextStep'],
    name: [
      'databases[].confirmedColumns[].column',
      'databases[].confirmedColumns[].schema',
      'databases[].confirmedColumns[].table',
      'databases[].counts[].codeColumn',
      'databases[].counts[].schema',
      'databases[].counts[].table',
      'databases[].counts[].timeColumn',
      'databases[].counts[].words[]',
      'databases[].name',
    ],
  },
  fivo_check_database_structure: {
    label: ['commandId', 'engineId'],
    ...prefixed(SUPPORTING_DATABASE_INVENTORY['read.database_structure']),
  },
  fivo_count_database_rows: {
    label: ['commandId', 'engineId'],
    ...prefixed(SUPPORTING_DATABASE_INVENTORY['read.database_count']),
    name: [
      'counted.codeColumn',
      'counted.schema',
      'counted.table',
      'counted.timeColumn',
      'counted.words[]',
    ],
  },
  fivo_engine_history: {
    fixed: [
      'engine.gatewayId',
      'engine.id',
      'nextCursor',
      'stateChanges[].fromState',
      'stateChanges[].toState',
    ],
    name: ['engine.name'],
    text: ['linkEvents[].reason'],
    code: ['stateChanges[].code'],
    version: ['restarts[].versionAfter', 'restarts[].versionBefore'],
  },
  fivo_engine_setup_status: {
    fixed: [
      'engine.agentLevel',
      'engine.certSha256',
      'engineId',
      'existingEngine.id',
      'gatewayId',
      'organizationId',
      'summary',
    ],
    name: ['engine.name', 'existingEngine.name'],
    label: ['engine.serverId', 'engine.family'],
    code: ['steps[].code'],
    version: ['engine.version'],
  },
  fivo_evidence_pack: {
    algorithm: ['list.rows[].keyAlgorithm', 'list.rows[].signatureAlgorithm'],
    // M35 F5: the rows of the section Topology are treated as fivo_topology_map treats the same
    // texts: ids and Fivo's own words are fixed (an object's id is never made from a host or a
    // name); the names of engines, channels, connectors and certificate aliases are names; a
    // variable as stored (`target`) is a label; a place's host is a host.
    fixed: [
      'contentSha256',
      'document.builtBy.id',
      'document.notReadableByCreator[]',
      'document.organization.id',
      'hashNote',
      'list.note',
      'list.rows[].acceptedBy.id',
      'list.rows[].action',
      'list.rows[].appliesTo',
      'list.rows[].area',
      'list.rows[].basis',
      'list.rows[].certainty',
      'list.rows[].channelRowId',
      'list.rows[].checkId',
      'list.rows[].cipher',
      'list.rows[].commandId',
      'list.rows[].day',
      'list.rows[].direction',
      'list.rows[].encryption',
      'list.rows[].encryptionBasis',
      'list.rows[].encryptionSetting',
      'list.rows[].engineId',
      'list.rows[].errorCode',
      'list.rows[].facts.{key}',
      'list.rows[].facts.{}.certificates[].fingerprintSha256',
      'list.rows[].facts.{}.detail.{key}',
      'list.rows[].facts.{}.detail.{}',
      'list.rows[].facts.{}.restsOn',
      'list.rows[].facts.{}.state',
      'list.rows[].findingId',
      'list.rows[].fingerprintSha256',
      'list.rows[].from.kind',
      'list.rows[].from.object',
      'list.rows[].from.reason',
      'list.rows[].group',
      'list.rows[].hipaa',
      'list.rows[].id',
      'list.rows[].keyId',
      'list.rows[].kind',
      'list.rows[].leafFingerprintSha256',
      'list.rows[].outcome',
      'list.rows[].owner.id',
      'list.rows[].ownership',
      'list.rows[].publicKeySha256',
      'list.rows[].remediationOwner.id',
      'list.rows[].revokedBy.id',
      'list.rows[].rule',
      'list.rows[].ruleId',
      'list.rows[].scheme',
      'list.rows[].section',
      'list.rows[].sentence',
      'list.rows[].severity',
      'list.rows[].mapSha256',
      'list.rows[].rowSha256',
      'list.rows[].targetKind',
      'list.rows[].timeZone',
      'list.rows[].tlsProbe',
      'list.rows[].tlsVersion',
      'list.rows[].to.kind',
      'list.rows[].to.object',
      'list.rows[].to.reason',
      'list.rows[].transport',
      'list.rows[].versionSupport',
      'omittedFields[]',
      'packId',
      'sections.accessAudit.basisNote',
      'sections.accessAudit.engines[].engineId',
      'sections.accessAudit.engines[].lastPassErrorCode',
      'sections.accessAudit.hipaa[]',
      'sections.addressChanges.basisNote',
      'sections.addressChanges.engines[].engineId',
      'sections.addressChanges.hipaa[]',
      'sections.addressChanges.note',
      'sections.certificates.basisNote',
      'sections.certificates.hipaa[]',
      'sections.certificates.passes[].engineId',
      'sections.certificates.passes[].keystoreScan',
      'sections.certificates.passes[].keystoreScanCode',
      'sections.certificates.passes[].truststoreScan',
      'sections.certificates.passes[].truststoreScanCode',
      'sections.certificates.truststore[].engineId',
      'sections.channelChanges.basisNote',
      'sections.channelChanges.engines[].engineId',
      'sections.channelChanges.hipaa[]',
      'sections.channelChanges.note',
      'sections.encryption.basisNote',
      'sections.encryption.collection[].engineId',
      'sections.encryption.hipaa[]',
      'sections.encryption.outcomeCounts[].outcome',
      'sections.findings.basisNote',
      'sections.findings.hipaa[]',
      'sections.findings.severityCounts[].severity',
      'sections.flowMap.basisNote',
      'sections.flowMap.engines[].engineId',
      'sections.flowMap.hipaa[]',
      // Fivo's own constant (FLOW_MAP_CODE_ROUTING_NOTE), as it was when the pack was made.
      'sections.flowMap.note',
      'sections.inventory.basisNote',
      'sections.inventory.hipaa[]',
      'sections.retention.basisNote',
      'sections.retention.hipaa[]',
      'sections.retention.lastChainCheck.action',
      'sections.retention.lastChainCheck.outcome',
      'sections.retention.lastRetentionRun.action',
      'sections.retention.lastRetentionRun.outcome',
      'sections.retention.signingKeys.rows[].keyId',
      'sections.retention.signingKeys.rows[].publicKeySha256',
      'sections.topologyMap.basisNote',
      'sections.topologyMap.engineLayers[].engineId',
      'sections.topologyMap.engineLayers[].layer',
      'sections.topologyMap.engines[].cut.reasons[]',
      'sections.topologyMap.engines[].engineId',
      'sections.topologyMap.engines[].scripts.notReadReason',
      'sections.topologyMap.engines[].scripts.state',
      'sections.topologyMap.hipaa[]',
      'sections.topologyMap.layerSources[].engineId',
      'sections.topologyMap.layerSources[].layer',
      'sections.topologyMap.layerSources[].source',
      'sections.topologyMap.layersNotCollected[].title',
      'sections.topologyMap.layers[].layer',
      'sections.topologyMap.layers[].title',
      'sections.topologyMap.note',
      'sections.topologyMap.savedMapEngines[].engineId',
      'sections.topologyMap.savedMapEngines[].last.day',
      'sections.topologyMap.savedMapEngines[].last.mapDay',
      'sections.topologyMap.savedMapEngines[].last.mapSha256',
      'sections.topologyMap.savedMapEngines[].last.rowSha256',
      'sections.topologyMap.savedMapEngines[].last.sentence',
      'sections.topologyMap.savedMapEngines[].last.state',
      'sections.topologyMap.savedMapEngines[].last.timeZone',
      'sections.topologyMap.savedMapEngines[].sentence',
      'sections.topologyMap.savedMapNote',
      'signOff.contentSha256',
      'statement',
    ],
    name: [
      'document.organization.name',
      'list.rows[].alias',
      'list.rows[].channelName',
      'list.rows[].connectorName',
      'list.rows[].engineName',
      'list.rows[].facts.{}.certificates[].alias',
      'list.rows[].from.connectorName',
      'list.rows[].from.engineName',
      'list.rows[].from.name',
      'list.rows[].groupName',
      'list.rows[].name',
      'list.rows[].to.connectorName',
      'list.rows[].to.engineName',
      'list.rows[].to.name',
      'sections.accessAudit.engines[].engineName',
      'sections.addressChanges.engines[].engineName',
      'sections.channelChanges.engines[].engineName',
      'sections.topologyMap.engines[].engineName',
    ],
    label: [
      'createdBy',
      'list.rows[].connectorId',
      'list.rows[].evidence.{key}',
      'list.rows[].from.target',
      'list.rows[].mirthChannelId',
      'list.rows[].ruleName',
      'list.rows[].source',
      'list.rows[].target',
      'list.rows[].targetId',
      'list.rows[].targetName',
      'list.rows[].to.target',
      'list.rows[].username',
      'sections.certificates.passes[].plugin',
      'signOff.signedBy',
    ],
    // M32 R1g: a side of an address change holds a bare host name or IP address.
    host: [
      'list.rows[].after.host',
      'list.rows[].before.host',
      'list.rows[].host',
      'list.rows[].issuer',
      'list.rows[].subject',
    ],
    text: [
      'list.rows[].evidence.{}',
      'list.rows[].evidence.{}[]',
      'list.rows[].from',
      'list.rows[].title',
      'list.rows[].to',
    ],
    zone: ['document.period.timeZone'],
    product: ['list.rows[].product'],
    state: ['list.rows[].state'],
    version: ['list.rows[].version'],
  },
  fivo_execute_plan: {
    fixed: [
      'approval.approvalId',
      'approval.engineId',
      'approval.expiresAt',
      'approval.status',
      'run.finishedAt',
      'run.planId',
      'run.runId',
      'run.startedAt',
      'run.steps[].channelRowId',
      'run.steps[].commandId',
      'run.steps[].commandStatus',
      'run.steps[].engineId',
      'run.steps[].explanation',
      'run.steps[].tool',
      'run.summary',
      'summary',
    ],
    text: ['run.steps[].resultSummary'],
  },
  fivo_fleet_status: {
    fixed: [
      'enginesByState[].state',
      'staleGatewayEngines[].engineId',
      'staleGatewayEngines[].gatewayId',
    ],
    name: ['staleGatewayEngines[].engineName'],
    state: ['channelsByState[].state'],
  },
  fivo_get_alert: {
    fixed: [
      'alert.channelRowId',
      'alert.checkId',
      'alert.engineId',
      'alert.findingId',
      'alert.gatewayId',
      'alert.id',
    ],
    name: ['alert.channelName', 'alert.engineName', 'alert.gatewayName'],
    label: ['alert.observed.{key}', 'alert.timeline[].actorId'],
    text: ['alert.resolveReason', 'alert.timeline[].reason'],
  },
  fivo_get_cert_renewal: {
    fixed: [
      'nextCursor',
      'renewals[].approvedBy.id',
      'renewals[].certificateId',
      'renewals[].engineId',
      'renewals[].id',
      'renewals[].marks.autoStoppedCode',
      'renewals[].newFingerprintSha256',
      'renewals[].oldFingerprintSha256',
      'renewals[].reasonCode',
      'renewals[].requestedBy.id',
      'renewals[].steps[].outcome',
      'sendersOnOtherEngines.named.connectors[].channelRowId',
      'sendersOnOtherEngines.named.connectors[].engineId',
      'sendersOnOtherEngines.senders[].channelRowId',
      'sendersOnOtherEngines.senders[].engineId',
    ],
    name: ['renewals[].alias'],
    label: ['renewals[].channelIds[]'],
    zone: ['schedule.timeZone'],
  },
  fivo_get_channel: {
    fixed: [
      'channel.engine.state',
      'channel.engineId',
      'channel.group.id',
      'channel.id',
      'channel.tls[].cipher',
      'channel.tls[].outcome',
    ],
    name: ['channel.engine.name', 'channel.group.name', 'channel.name'],
    label: ['channel.channelId', 'channel.inventory.{key}'],
    text: ['channel.inventory.{}'],
    state: ['channel.state'],
    algorithm: ['channel.tls[].version'],
  },
  fivo_get_channel_code: {
    name: ['result.name'],
    label: ['commandId', 'engineId', 'result.channel_id'],
    code: ['result.code'],
  },
  fivo_get_connector_settings: {
    fixed: ['result.digest'],
    name: ['result.class', 'result.name', 'result.plugins[].type'],
    connector_type: ['result.type'],
    data_type: ['result.data_types[].type'],
    // On the list of the settings Fivo knows, else the rule of a label.
    setting_name: [
      'result.settings[].property',
      'result.not_shown[].property',
      'result.plugins[].settings[].property',
      'result.plugins[].not_shown[].property',
      'result.data_types[].settings[].property',
      'result.data_types[].not_shown[].property',
    ],
    setting: [
      'result.settings[].setting',
      'result.plugins[].settings[].setting',
      'result.data_types[].settings[].setting',
    ],
    text: [
      'result.settings[].text',
      'result.plugins[].settings[].text',
      'result.data_types[].settings[].text',
    ],
    host: [
      'result.settings[].host',
      'result.plugins[].settings[].host',
      'result.data_types[].settings[].host',
    ],
    folder: [
      'result.settings[].folder',
      'result.plugins[].settings[].folder',
      'result.data_types[].settings[].folder',
    ],
    sql: [
      'result.settings[].sql',
      'result.plugins[].settings[].sql',
      'result.data_types[].settings[].sql',
    ],
    code: [
      'result.settings[].code',
      'result.plugins[].settings[].code',
      'result.data_types[].settings[].code',
    ],
    template: [
      'result.settings[].template',
      'result.plugins[].settings[].template',
      'result.data_types[].settings[].template',
    ],
    label: [
      'commandId',
      'engineId',
      'result.channel_id',
      'result.settings[].key',
      'result.settings[].label',
      'result.plugins[].settings[].key',
      'result.plugins[].settings[].label',
      'result.data_types[].settings[].key',
      'result.data_types[].settings[].label',
    ],
  },
  fivo_get_document_template: {
    fixed: ['result.digest'],
    name: ['result.name'],
    setting: ['result.document_type'],
    label: ['commandId', 'engineId', 'result.channel_id'],
    html: ['result.template'],
  },
  fivo_get_channel_definition: {
    label: ['commandId', 'engineId'],
    definition: ['result.definition'],
    version: ['result.engineVersion'],
  },
  fivo_get_channel_details: {
    name: ['result.destinations[].name', 'result.name', 'result.source.name'],
    label: [
      'commandId',
      'engineId',
      'result.channel_id',
      'result.destinations[].filter[].name',
      'result.destinations[].response_transformer[].name',
      'result.destinations[].transformer[].name',
      'result.metadata_columns[].name',
      'result.metadata_columns[].type',
      'result.source.filter[].name',
      'result.source.response_transformer[].name',
      'result.source.transformer[].name',
    ],
    host: [
      'result.destinations[].host',
      'result.destinations[].path',
      'result.source.host',
      'result.source.path',
    ],
    text: ['result.description'],
    state: [
      'result.destinations[].counters.state',
      'result.initial_state',
      'result.source.counters.state',
      'result.state',
    ],
    step_type: [
      'result.destinations[].filter[].type',
      'result.destinations[].response_transformer[].type',
      'result.destinations[].transformer[].type',
      'result.source.filter[].type',
      'result.source.response_transformer[].type',
      'result.source.transformer[].type',
    ],
    data_type: [
      'result.destinations[].inbound_data_type',
      'result.destinations[].outbound_data_type',
      'result.source.inbound_data_type',
      'result.source.outbound_data_type',
    ],
    connector_type: ['result.destinations[].type', 'result.source.type'],
  },
  fivo_get_channel_map: {
    label: ['commandId', 'engineId', 'result.channel_id', 'result.keys[].key'],
  },
  fivo_get_code_template: {
    name: ['result.name'],
    label: ['commandId', 'engineId', 'result.id'],
    code: ['result.code'],
    step_type: ['result.type'],
  },
  fivo_get_configuration_map: {
    fixed: ['result.digest'],
    label: ['commandId', 'engineId', 'result.entries[].key'],
    text: ['result.entries[].comment'],
  },
  fivo_get_connection_logs: {
    label: ['commandId', 'engineId', 'result.logs[].channel_id', 'result.states[].channel_id'],
    time: ['result.logs[].at'],
    connector_type: ['result.logs[].connector_type'],
    state: ['result.logs[].event', 'result.states[].state'],
  },
  fivo_get_engine: {
    fixed: [
      'engine.facilityId',
      'engine.gatewayId',
      'engine.gatewayStatus',
      'engine.id',
      'engine.state',
    ],
    name: ['engine.name'],
    label: ['engine.inventory.{key}', 'engine.family'],
    text: ['engine.inventory.{}'],
    state: ['engine.channelsByState[].state'],
    version: ['engine.discoveredVersion'],
  },
  fivo_get_engine_inventory: {
    name: ['result.channels[].group', 'result.channels[].name', 'result.groups[].name'],
    label: [
      'commandId',
      'engineId',
      'result.channels[].channel_id',
      'result.channels[].depends_on[]',
      'result.channels[].tags[]',
      'result.groups[].id',
      'result.ports_in_use[].channel_id',
    ],
  },
  fivo_get_global_map: {
    label: ['commandId', 'engineId', 'result.channel_id', 'result.keys[].key'],
  },
  fivo_get_global_scripts: {
    fixed: ['result.digest'],
    label: ['commandId', 'engineId'],
    code: ['result.scripts[].code'],
  },
  fivo_get_message_content: {
    label: [
      'commandId',
      'engineId',
      'result.attachments[].id',
      'result.attachments[].type',
      'result.channel_id',
      'result.connectors[].maps.channel[].key',
      'result.connectors[].maps.connector[].key',
      'result.connectors[].maps.response[].key',
      'result.connectors[].maps.source[].key',
      'result.server_id',
    ],
    text: [
      'result.connectors[].errors.postprocessor',
      'result.connectors[].errors.processing',
      'result.connectors[].errors.response',
      'result.connectors[].maps.channel[].value',
      'result.connectors[].maps.connector[].value',
      'result.connectors[].maps.response[].value',
      'result.connectors[].maps.source[].value',
      'result.connectors[].stages[].content',
    ],
    data_type: ['result.connectors[].stages[].data_type'],
    name: ['result.connectors[].connector'],
  },
  // M30 L4a: every text of a Safe view is pinned by the view's own strict schema
  // (message-view.ts: a made-up value from its list, a stand-in by its pattern, a value shown
  // as it is by `asIsAllowed`, a name from a fixed list), which JSON Schema cannot say.
  fivo_get_message_view: {
    fixed: [
      'result.connectors[].view.between[].from_place.segment',
      'result.connectors[].view.between[].from_stage',
      'result.connectors[].view.between[].place.segment',
      'result.connectors[].view.between[].to_stage',
      'result.connectors[].view.stages[].stage',
      'result.connectors[].view.stages[].view.findings[].path[]',
      'result.connectors[].view.stages[].view.findings[].place.segment',
      'result.connectors[].view.stages[].view.leaves[].path[]',
      'result.connectors[].view.stages[].view.leaves[].value.value',
      'result.connectors[].view.stages[].view.message_type',
      'result.connectors[].view.stages[].view.segments[].fields[].value.value',
      'result.connectors[].view.stages[].view.segments[].name',
      'result.connectors[].view.stages[].view.version',
    ],
    label: ['commandId', 'engineId', 'result.channel_id'],
  },
  fivo_read_engine_database: {
    label: ['commandId', 'engineId'],
    fixed: (ENGINE_DATABASE_READ_INVENTORY.fixed ?? []).map((path) => `result.${path}`),
  },
  fivo_get_pruner_status: {
    label: ['commandId', 'engineId'],
    state: ['result.current_state'],
    time: ['result.last_run', 'result.next_run'],
  },
  fivo_get_server_details: {
    name: ['result.server_name'],
    label: ['commandId', 'engineId', 'result.environment', 'result.server_id'],
    time: ['result.build_date'],
    product: [
      'result.database.type',
      'result.database.version',
      'result.jvm',
      'result.os.arch',
      'result.os.name',
    ],
    algorithm: ['result.encryption.algorithm', 'result.encryption.digest_algorithm'],
    version: ['result.os.version', 'result.version'],
    state: ['result.status'],
    zone: ['result.time_zone'],
  },
  fivo_get_server_log: {
    label: ['commandId', 'engineId', 'result.lines[].level', 'result.lines[].logger'],
    text: ['result.lines[].message'],
    time: ['result.lines[].at'],
  },
  fivo_halt_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_import_channel: {
    fixed: ['command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
    label: ['channelId'],
  },
  fivo_list_alerts: {
    fixed: [
      'alerts[].channelRowId',
      'alerts[].checkId',
      'alerts[].engineId',
      'alerts[].findingId',
      'alerts[].gatewayId',
      'alerts[].id',
      'nextCursor',
    ],
    name: ['alerts[].channelName', 'alerts[].engineName', 'alerts[].gatewayName'],
    label: ['alerts[].observed.{key}'],
    text: ['alerts[].resolveReason'],
  },
  fivo_list_audit_events: {
    fixed: [
      'events[].action',
      'events[].engineId',
      'events[].onBehalfOfUserId',
      'events[].outcome',
      'events[].targetType',
      'nextCursor',
    ],
    label: ['events[].actorId', 'events[].targetId'],
  },
  fivo_list_backups: {
    fixed: [
      'backups[].agentOwnerUserId',
      'backups[].backupId',
      'backups[].channelRowId',
      'backups[].codeTemplateId',
      'backups[].commandId',
      'backups[].createdAt',
      'backups[].createdByAgentId',
      'backups[].createdByServiceId',
      'backups[].createdByUserId',
      'backups[].engineId',
      'backups[].kind',
      'nextBefore',
    ],
    text: ['backups[].reason'],
  },
  fivo_list_certificates: {
    algorithm: ['result.certificates[].key_algorithm', 'result.certificates[].signature_algorithm'],
    fixed: ['result.certificates[].fingerprint_sha256'],
    name: ['result.certificates[].alias'],
    label: ['commandId', 'engineId', 'result.certificates[].channel_ids[]'],
    host: [
      'result.certificates[].issuer',
      'result.certificates[].san_dns[]',
      'result.certificates[].subject',
    ],
  },
  // M32 R1c: ids, the engine's own channel ids and fixed codes; a channel's name is a name.
  fivo_engine_changes: {
    // `action` and `rulesReason` are fixed codes of the plugin, of lower-case letters, digits,
    // `_` and `.` only (the hub stores a line only when it fits that shape).
    fixed: [
      'changes[].action',
      'changes[].channelId',
      'changes[].channelRowId',
      'changes[].commandId',
      'changes[].id',
      'changes[].rulesReason',
      // R1e: a counted run's action codes are the same fixed codes; its day is a date.
      'changes[].run.byAction[].action',
      'changes[].run.day',
      'engineId',
      'nextCursor',
    ],
    name: ['changes[].channelName'],
    version: ['plugin.pluginVersion'],
  },
  fivo_list_address_changes: {
    // M32 R1g: a host is a bare host name or IP address (0161 holds nothing else); the
    // answer already gives null for one this filter would not show whole.
    fixed: [
      'changes[].channelRowId',
      'changes[].engineId',
      'changes[].id',
      'changes[].who.command.agentId',
      'changes[].who.command.approverUserId',
      'changes[].who.command.commandId',
      'changes[].who.command.userId',
      'nextCursor',
    ],
    name: [
      'changes[].channelName',
      'changes[].connectorName',
      'changes[].engineName',
      'changes[].who.command.agentName',
    ],
    label: [
      'changes[].who.command.approverName',
      'changes[].who.command.userName',
      'changes[].who.engineUser.name',
      'changes[].who.engineUser.username',
    ],
    host: ['changes[].after.host', 'changes[].before.host'],
    text: ['changes[].who.text'],
  },
  fivo_topology_map: withSavedMap({
    // M34 T3: ids, fixed words and Fivo's own sentences; names of engines, groups, channels,
    // connectors and certificate aliases; a person's name and a variable as labels. A host is
    // a bare host name or IP address, and the answer already gives null for one this filter
    // would not show whole. The same rule hides a folder and a database name (M35 O1). The
    // id of an object is made from its address only where that address is shown.
    fixed: [
      'asOf',
      'likelyNote',
      'map.channels[].channelRowId',
      'map.channels[].facts.findings.findings[].checkId',
      'map.channels[].facts.findings.findings[].id',
      'map.channels[].facts.people.changedBy.actors[].id',
      'map.channels[].facts.people.owner.userId',
      'map.channels[].group',
      'map.channels[].id',
      'map.connections[].facts.certificates.receiver.presents.certificates[].certificateId',
      'map.connections[].facts.certificates.receiver.presents.certificates[].fingerprintSha256',
      'map.connections[].facts.certificates.receiver.trusts.certificates[].certificateId',
      'map.connections[].facts.certificates.receiver.trusts.certificates[].fingerprintSha256',
      'map.connections[].facts.certificates.sender.presents.certificates[].certificateId',
      'map.connections[].facts.certificates.sender.presents.certificates[].fingerprintSha256',
      'map.connections[].facts.certificates.sender.trusts.certificates[].certificateId',
      'map.connections[].facts.certificates.sender.trusts.certificates[].fingerprintSha256',
      'map.connections[].facts.findings.findings[].checkId',
      'map.connections[].facts.findings.findings[].id',
      'map.connections[].from.channelRowId',
      'map.connections[].from.connectorId',
      'map.connections[].from.engineId',
      'map.connections[].from.object',
      'map.connections[].id',
      // M35 F2a: a fixed code and the ids of the open fix job and of the channel it paused.
      'map.connections[].openJob.detail.endCode',
      'map.connections[].openJob.detail.jobId',
      'map.connections[].openJob.detail.pausedByJob.channelRowId',
      'map.connections[].to.channelRowId',
      'map.connections[].to.connectorId',
      'map.connections[].to.engineId',
      'map.connections[].through',
      'map.connections[].to.object',
      'map.connections[].transport',
      'map.code.channels[].channel',
      'map.code.links[].from.connectorId',
      'map.code.links[].from.object',
      'map.code.links[].through',
      'map.code.links[].to.connectorId',
      'map.code.links[].to.object',
      'map.code.objects[].id',
      'map.code.objects[].scheme',
      'map.code.objects[].typeName',
      'map.code.scriptsWithoutUse[].channel',
      'map.code.uses[].channel',
      'map.code.uses[].connectorId',
      'map.code.uses[].object',
      'map.engine.id',
      'map.groups[].groupId',
      'map.groups[].id',
      'map.objects[].id',
      'map.objects[].scheme',
      'map.objects[].typeName',
      'map.places[].id',
      'map.places[].scheme',
      'map.start.object',
      'map.summary.linksMayBeIncomplete.channels[].channelRowId',
      'map.summary.patientDataEncryptionNotKnown.connections[].channelRowId',
      'map.summary.patientDataEncryptionNotKnown.connections[].connectionId',
      'map.summary.patientDataNotEncrypted.connections[].channelRowId',
      'map.summary.patientDataNotEncrypted.connections[].connectionId',
      'map.uses[].channel',
      'map.uses[].connections[]',
      'map.uses[].connectorId',
      'map.uses[].object',
      'map.uses[].transport',
      'note',
    ],
    name: [
      'map.channels[].name',
      // M35 O2: what code uses, treated as the same fact of a connector is.
      'map.code.channels[].scriptsNotRead[].script.template',
      'map.code.links[].from.script.template',
      'map.code.links[].to.script.template',
      'map.code.uses[].connectorName',
      'map.code.uses[].script.template',
      'map.connections[].facts.certificates.receiver.presents.certificates[].alias',
      'map.connections[].facts.certificates.receiver.trusts.certificates[].alias',
      'map.connections[].facts.certificates.sender.presents.certificates[].alias',
      'map.connections[].facts.certificates.sender.trusts.certificates[].alias',
      'map.connections[].from.channelName',
      'map.connections[].from.connectorName',
      'map.connections[].from.engineName',
      'map.connections[].to.channelName',
      'map.connections[].to.connectorName',
      'map.connections[].to.engineName',
      'map.engine.name',
      'map.groups[].name',
      'map.summary.linksMayBeIncomplete.channels[].channelName',
      'map.summary.patientDataEncryptionNotKnown.connections[].channelName',
      'map.summary.patientDataEncryptionNotKnown.connections[].connectorName',
      'map.summary.patientDataNotEncrypted.connections[].channelName',
      'map.summary.patientDataNotEncrypted.connections[].connectorName',
      'map.uses[].connectorName',
    ],
    label: [
      'map.channels[].facts.people.changedBy.actors[].name',
      'map.channels[].facts.people.owner.name',
      'map.connections[].from.target',
      'map.connections[].to.target',
      'map.code.objects[].variable',
      'map.objects[].variable',
    ],
    state: ['map.channels[].state'],
    host: [
      'map.code.links[].tables[]',
      'map.code.objects[].database',
      'map.code.objects[].folder',
      'map.code.objects[].host',
      'map.code.objects[].instance',
      'map.code.objects[].target',
      'map.code.uses[].tables[]',
      'map.objects[].database',
      'map.objects[].folder',
      'map.objects[].host',
      'map.objects[].instance',
      'map.objects[].target',
      'map.places[].host',
      // As the name of the database they are in. Nothing fills them yet (M35 O2: map.code).
      'map.uses[].tables[]',
    ],
  }),
  fivo_channel_uses: {
    // M35 O2: each field as fivo_topology_map and fivo_list_channel_links treat it.
    fixed: [
      'asOf',
      'uses.after[].channelRowId',
      'uses.after[].engineId',
      'uses.after[].here.connectorId',
      'uses.after[].there.connectorId',
      'uses.after[].through',
      'uses.before[].channelRowId',
      'uses.before[].engineId',
      'uses.before[].here.connectorId',
      'uses.before[].there.connectorId',
      'uses.before[].through',
      'uses.channel.channelRowId',
      'uses.channel.engineId',
      'uses.destinations[].connectorId',
      'uses.destinations[].object',
      'uses.destinations[].transport',
      'uses.likelyNote',
      'uses.note',
      'uses.objects[].id',
      'uses.objects[].scheme',
      'uses.objects[].typeName',
      'uses.sources[].connectorId',
      'uses.sources[].object',
      'uses.sources[].transport',
      'uses.unknown[].channelRowId',
      'uses.unknown[].transport',
      'uses.uses[].connectorId',
      'uses.uses[].object',
    ],
    name: [
      'uses.after[].channelName',
      'uses.after[].engineName',
      'uses.after[].here.connectorName',
      'uses.after[].here.script.template',
      'uses.after[].there.connectorName',
      'uses.after[].there.script.template',
      'uses.before[].channelName',
      'uses.before[].engineName',
      'uses.before[].here.connectorName',
      'uses.before[].here.script.template',
      'uses.before[].there.connectorName',
      'uses.before[].there.script.template',
      'uses.channel.engineName',
      'uses.channel.name',
      'uses.destinations[].connectorName',
      'uses.scripts[].connectorName',
      'uses.scripts[].script.template',
      'uses.sources[].connectorName',
      'uses.unknown[].channelName',
      'uses.unknown[].connectorName',
      'uses.unknown[].script.template',
      'uses.uses[].connectorName',
      'uses.uses[].script.template',
    ],
    label: ['uses.objects[].variable', 'uses.unknown[].connectorId', 'uses.unknown[].target'],
    host: [
      'uses.after[].tables[]',
      'uses.before[].tables[]',
      'uses.objects[].database',
      'uses.objects[].folder',
      'uses.objects[].host',
      'uses.objects[].instance',
      'uses.objects[].target',
      'uses.uses[].tables[]',
    ],
  },
  fivo_list_channel_changes: {
    fixed: [
      'changes[].backupId',
      'changes[].channelRowId',
      'changes[].group.id',
      'changes[].id',
      'changes[].previousBackupId',
      'changes[].who.command.agentId',
      'changes[].who.command.approverUserId',
      'changes[].who.command.commandId',
      'changes[].who.command.userId',
      'engineId',
      'nextCursor',
    ],
    name: ['changes[].channelName', 'changes[].group.name', 'changes[].who.command.agentName'],
    label: [
      'changes[].mirthChannelId',
      'changes[].who.command.approverName',
      'changes[].who.command.userName',
      'changes[].who.engineUser.name',
      'changes[].who.engineUser.username',
    ],
    text: ['changes[].who.text'],
  },
  fivo_list_channel_contexts: {
    fixed: [
      'channels[].channelRowId',
      'channels[].confirmed.fromPartnerId',
      'channels[].confirmed.toPartnerId',
      'channels[].confirmed.updatedAt',
      'channels[].group.id',
      'channels[].openProposal.createdAt',
      'channels[].openProposal.fromPartnerId',
      'channels[].openProposal.id',
      'channels[].openProposal.proposedByAgentId',
      'channels[].openProposal.toPartnerId',
      'channels[].suggestion.fromPartner.partnerId',
      'channels[].suggestion.toPartner.partnerId',
      'engineId',
      'nextCursor',
      'partners[].codes[].channelRowId',
      'partners[].id',
      'suggestionNote',
    ],
    name: ['channels[].group.name', 'channels[].name'],
    label: ['partners[].name'],
    text: [
      'channels[].suggestion.carries.reason',
      'channels[].suggestion.fromPartner.reason',
      'channels[].suggestion.job.reason',
      'channels[].suggestion.toPartner.reason',
    ],
    code: ['partners[].codes[].code'],
  },
  fivo_list_channel_links: {
    fixed: [
      'engineId',
      'likelyNote',
      'links[].from.channelRowId',
      'links[].from.transport',
      'links[].scheme',
      'links[].to.channelRowId',
      'links[].to.transport',
      'nextCursor',
      'noIdColumn[].channelRowId',
      // flowMapCodeNote: Fivo's own sentences and counts.
      'note',
      'related[].members[].channelRowId',
      'related[].scheme',
      'unknown[].channelRowId',
      'unknown[].transport',
    ],
    name: [
      'links[].from.channelName',
      'links[].from.connectorName',
      'links[].from.script.template',
      'links[].to.channelName',
      'links[].to.connectorName',
      'links[].to.script.template',
      'noIdColumn[].channelName',
      'related[].members[].channelName',
      'related[].members[].script.template',
      'unknown[].channelName',
      'unknown[].connectorName',
      'unknown[].script.template',
    ],
    label: [
      'links[].from.connectorId',
      'links[].to.connectorId',
      'related[].members[].connectorId',
      'unknown[].connectorId',
      'unknown[].target',
    ],
    text: ['links[].place', 'links[].tables[].database', 'related[].place'],
    // M35 O2: a table as the name of the database it is in.
    host: ['links[].tables[].table', 'related[].table'],
  },
  fivo_list_channels: {
    fixed: [
      'channels[].activity.alerts.firstAlertId',
      'channels[].activity.historySince',
      'channels[].activity.lastMessageAt',
      'channels[].activity.stateSince',
      'channels[].engineId',
      'channels[].group.id',
      'channels[].id',
      'nextCursor',
    ],
    name: ['channels[].group.name', 'channels[].name'],
    label: ['channels[].channelId'],
    state: ['channels[].state'],
  },
  fivo_list_code_templates: {
    name: ['result.libraries[].name', 'result.templates[].name'],
    label: [
      'commandId',
      'engineId',
      'result.libraries[].enabled_channel_ids[]',
      'result.libraries[].id',
      'result.libraries[].template_ids[]',
      'result.templates[].id',
    ],
    step_type: ['result.templates[].type'],
  },
  fivo_list_engine_alerts: {
    name: ['result.alerts[].name'],
    label: [
      'commandId',
      'engineId',
      'result.alerts[].action_types[]',
      'result.alerts[].error_types[]',
      'result.alerts[].id',
      'result.alerts[].trigger',
    ],
  },
  fivo_list_engine_events: {
    label: [
      'commandId',
      'engineId',
      'result.events[].channel_id',
      'result.events[].level',
      'result.events[].name',
    ],
    host: ['result.events[].ip_address'],
    text: ['result.events[].outcome'],
  },
  fivo_list_engines: {
    fixed: [
      'engines[].facilityId',
      'engines[].gatewayId',
      'engines[].gatewayStatus',
      'engines[].id',
      'engines[].state',
      'nextCursor',
    ],
    label: ['engines[].family'],
    name: ['engines[].name'],
    version: ['engines[].discoveredVersion'],
  },
  fivo_list_error_messages: {
    label: ['commandId', 'engineId', 'result.channel_id'],
    state: ['result.messages[].status'],
    name: ['result.messages[].connector'],
  },
  fivo_list_extensions: {
    name: ['result.connectors[].name', 'result.plugins[].name'],
    label: ['commandId', 'engineId'],
    version: [
      'result.connectors[].mirth_version',
      'result.connectors[].version',
      'result.plugins[].mirth_version',
      'result.plugins[].version',
    ],
  },
  fivo_list_findings: {
    fixed: [
      'findings[].checkId',
      'findings[].engineId',
      'findings[].hipaa',
      'findings[].id',
      'findings[].remediationOwnerId',
      'findings[].rules[].appliesTo',
      'findings[].rules[].name',
      'findings[].rules[].ruleId',
      'findings[].rules[].section',
      'findings[].rules[].statusCheckedOn',
      'nextCursor',
    ],
    label: ['findings[].evidence.{key}', 'findings[].targetId'],
    text: ['findings[].evidence.{}', 'findings[].evidence.{}[]'],
  },
  fivo_list_gateways: {
    fixed: [
      'autoUpdate.stoppedBecauseGatewayId',
      'gateways[].facilityId',
      'gateways[].id',
      'gateways[].labels[].nextStep',
      'nextCursor',
    ],
    name: ['gateways[].name'],
    host: ['gateways[].addresses[]', 'gateways[].hostname', 'gateways[].seenFrom'],
    version: ['autoUpdate.targetVersion', 'gateways[].reportedVersion'],
    product: ['gateways[].os'],
  },
  fivo_list_messages: {
    label: ['commandId', 'engineId', 'result.messages[].server_id'],
    name: ['result.messages[].connectors[].connector'],
  },
  // M32 R1c: channel ids made by the engine and Fivo's own ids; a channel's name is a name.
  fivo_message_lineage: {
    fixed: [
      'channels[].channelId',
      'channels[].channelRowId',
      'result.hops[].source_channel_id',
      'result.hops[].target_channel_id',
    ],
    label: ['commandId', 'engineId'],
    name: ['channels[].name'],
  },
  fivo_list_organizations: {
    fixed: ['organizations[].facilities[].id', 'organizations[].id'],
    name: ['organizations[].facilities[].name', 'organizations[].name'],
  },
  fivo_pause_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_phi_flow_map: {
    fixed: [
      'engineId',
      'engines[].edges[].channelRowId',
      'engines[].edges[].encryption',
      'engines[].edges[].encryptionBasis',
      'engines[].edges[].encryptionSetting',
      'engines[].edges[].probedAt',
      'engines[].edges[].tlsProbe',
      'engines[].edges[].transport',
      'engines[].engineId',
      'engines[].nodes[].channelRowId',
      'engines[].nodes[].id',
      'engines[].nodes[].ownerId',
      'engines[].nodes[].scheme',
      'nextCursor',
      // flowMapCodeNote: Fivo's own sentences and counts.
      'note',
      'plaintextPhiExits[].basis',
      'plaintextPhiExits[].channelRowId',
      'plaintextPhiExits[].engineId',
    ],
    label: [
      'engines[].edges[].connectorId',
      'engines[].nodes[].mirthChannelId',
      'engines[].nodes[].target',
      'plaintextPhiExits[].connectorId',
    ],
    host: ['engines[].nodes[].host'],
    text: ['engines[].edges[].from', 'engines[].edges[].to', 'plaintextPhiExits[].to'],
    name: ['engines[].nodes[].name'],
  },
  // M29 C3a. `alias` is the agent's own word, held to a form by the schema; `summary` is one constant sentence.
  fivo_plan_certificate: {
    fixed: ['creationId', 'engineId', 'summary'],
    name: ['alias'],
  },
  // M35 F2a, F3a. `trustedAlias` is a name of a certificate store, or the agent's own word held to a form.
  fivo_plan_fix: {
    fixed: [
      'jobId',
      'renewal.trustingConnectors[].channelRowId',
      'renewal.trustingConnectors[].engineId',
      'summary',
    ],
    name: ['trustedAlias'],
  },
  fivo_plan_action: {
    fixed: [
      'expiresAt',
      'planHash',
      'planId',
      'steps[].channelRowId',
      'steps[].engineId',
      'steps[].tool',
      'summary',
    ],
  },
  fivo_plan_cert_renewal: {
    fixed: ['certificateId', 'engineId', 'renewalId', 'summary'],
  },
  fivo_propose_channel_context: {
    fixed: ['engineId', 'results[].channelRowId', 'results[].proposalId', 'summary'],
  },
  fivo_propose_classification: {
    fixed: ['channelRowId', 'engineId', 'proposalId', 'summary'],
  },
  fivo_read: {
    fixed: ['tool'],
    label: ['answer.{key}'],
    text: ['answer.{}'],
  },
  fivo_redeploy_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_reprocess_message: {
    fixed: [
      'backupId',
      'channelRowId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_resume_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_run_status: {
    fixed: [
      'finishedAt',
      'planId',
      'runId',
      'startedAt',
      'steps[].channelRowId',
      'steps[].commandId',
      'steps[].commandStatus',
      'steps[].engineId',
      'steps[].explanation',
      'steps[].tool',
      'summary',
    ],
    text: ['steps[].resultSummary'],
  },
  fivo_search_tools: {
    // A tool's input schema as tools/list publishes it: Fivo's own JSON, whole (`.**`).
    fixed: [
      'full.description',
      'full.inputSchema.**',
      'full.name',
      'full.title',
      'tools[].does',
      'tools[].input',
      'tools[].name',
    ],
  },
  fivo_set_channel_enabled: {
    fixed: [
      'backupId',
      'channelRowId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_set_initial_state: {
    fixed: [
      'backupId',
      'channelRowId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_start_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_start_connector: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_stop_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_stop_connector: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_trace_stand_in: {
    label: ['commandId', 'engineId', 'result.channel_id'],
  },
  fivo_undeploy_channel: {
    fixed: ['channelRowId', 'command', 'commandId', 'deadlineAt', 'engineId', 'summary'],
  },
  fivo_update_channel: {
    fixed: [
      'backupId',
      'channelRowId',
      'codeTemplateId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_update_code_template: {
    fixed: [
      'backupId',
      'channelRowId',
      'codeTemplateId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_update_configuration_map: {
    fixed: [
      'backupId',
      'channelRowId',
      'codeTemplateId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_update_global_scripts: {
    fixed: [
      'backupId',
      'channelRowId',
      'codeTemplateId',
      'command',
      'commandId',
      'deadlineAt',
      'engineId',
      'summary',
    ],
  },
  fivo_validate_channel: {
    fixed: ['engineId', 'notChecked', 'summary'],
    text: ['findings[].message'],
    code: ['findings[].code', 'findings[].script'],
  },
  fivo_whoami: {
    fixed: ['agent.id', 'agent.scope.facilityId', 'agent.scope.orgId', 'organizations[].id'],
    label: ['agent.trustLevel'],
    name: ['agent.name', 'organizations[].name'],
  },
  'read.analyze_channel': {
    label: ['channel_id'],
  },
  'read.certificates': {
    algorithm: ['certificates[].key_algorithm', 'certificates[].signature_algorithm'],
    fixed: ['certificates[].fingerprint_sha256'],
    name: ['certificates[].alias'],
    label: ['certificates[].channel_ids[]'],
    host: ['certificates[].issuer', 'certificates[].san_dns[]', 'certificates[].subject'],
  },
  'read.channel_code': {
    name: ['name'],
    label: ['channel_id'],
    code: ['code'],
  },
  'read.connector_settings': {
    fixed: ['digest'],
    name: ['class', 'name', 'plugins[].type'],
    connector_type: ['type'],
    data_type: ['data_types[].type'],
    // On the list of the settings Fivo knows, else the rule of a label.
    setting_name: [
      'settings[].property',
      'not_shown[].property',
      'plugins[].settings[].property',
      'plugins[].not_shown[].property',
      'data_types[].settings[].property',
      'data_types[].not_shown[].property',
    ],
    setting: [
      'settings[].setting',
      'plugins[].settings[].setting',
      'data_types[].settings[].setting',
    ],
    text: ['settings[].text', 'plugins[].settings[].text', 'data_types[].settings[].text'],
    host: ['settings[].host', 'plugins[].settings[].host', 'data_types[].settings[].host'],
    folder: ['settings[].folder', 'plugins[].settings[].folder', 'data_types[].settings[].folder'],
    sql: ['settings[].sql', 'plugins[].settings[].sql', 'data_types[].settings[].sql'],
    code: ['settings[].code', 'plugins[].settings[].code', 'data_types[].settings[].code'],
    template: [
      'settings[].template',
      'plugins[].settings[].template',
      'data_types[].settings[].template',
    ],
    label: [
      'channel_id',
      'settings[].key',
      'settings[].label',
      'plugins[].settings[].key',
      'plugins[].settings[].label',
      'data_types[].settings[].key',
      'data_types[].settings[].label',
    ],
  },
  'read.document_template': {
    fixed: ['digest'],
    name: ['name'],
    setting: ['document_type'],
    label: ['channel_id'],
    html: ['template'],
  },
  'read.channel_definition': {
    definition: ['definition'],
    version: ['engineVersion'],
  },
  'read.channel_details': {
    name: ['destinations[].name', 'name', 'source.name'],
    label: [
      'channel_id',
      'destinations[].filter[].name',
      'destinations[].response_transformer[].name',
      'destinations[].transformer[].name',
      'metadata_columns[].name',
      'metadata_columns[].type',
      'source.filter[].name',
      'source.response_transformer[].name',
      'source.transformer[].name',
    ],
    host: ['destinations[].host', 'destinations[].path', 'source.host', 'source.path'],
    text: ['description'],
    state: ['destinations[].counters.state', 'initial_state', 'source.counters.state', 'state'],
    step_type: [
      'destinations[].filter[].type',
      'destinations[].response_transformer[].type',
      'destinations[].transformer[].type',
      'source.filter[].type',
      'source.response_transformer[].type',
      'source.transformer[].type',
    ],
    data_type: [
      'destinations[].inbound_data_type',
      'destinations[].outbound_data_type',
      'source.inbound_data_type',
      'source.outbound_data_type',
    ],
    connector_type: ['destinations[].type', 'source.type'],
  },
  'read.channel_map': {
    label: ['channel_id', 'keys[].key'],
  },
  'read.code_template': {
    name: ['name'],
    label: ['id'],
    code: ['code'],
    step_type: ['type'],
  },
  'read.code_templates': {
    name: ['libraries[].name', 'templates[].name'],
    label: [
      'libraries[].enabled_channel_ids[]',
      'libraries[].id',
      'libraries[].template_ids[]',
      'templates[].id',
    ],
    step_type: ['templates[].type'],
  },
  'read.configuration_map': {
    fixed: ['digest'],
    label: ['entries[].key'],
    text: ['entries[].comment'],
  },
  'read.connection_logs': {
    label: ['logs[].channel_id', 'states[].channel_id'],
    time: ['logs[].at'],
    connector_type: ['logs[].connector_type'],
    state: ['logs[].event', 'states[].state'],
  },
  'read.engine_alert': {
    fixed: ['digest'],
    name: ['content.name', 'name'],
    label: [
      'content.channels.disabled[]',
      'content.channels.enabled[]',
      'content.channels.partial[].channel_id',
      'id',
    ],
    host: ['content.subject'],
    text: ['content.actions[].recipient', 'content.body', 'content.pattern'],
  },
  'read.engine_alerts': {
    name: ['alerts[].name'],
    label: ['alerts[].action_types[]', 'alerts[].error_types[]', 'alerts[].id', 'alerts[].trigger'],
  },
  'read.engine_events': {
    label: ['events[].channel_id', 'events[].level', 'events[].name'],
    host: ['events[].ip_address'],
    text: ['events[].outcome'],
  },
  'read.engine_inventory': {
    name: ['channels[].group', 'channels[].name', 'groups[].name'],
    label: [
      'channels[].channel_id',
      'channels[].depends_on[]',
      'channels[].tags[]',
      'groups[].id',
      'ports_in_use[].channel_id',
    ],
  },
  'read.error_messages': {
    label: ['channel_id'],
    state: ['messages[].status'],
    name: ['messages[].connector'],
  },
  'read.extensions': {
    name: ['connectors[].name', 'plugins[].name'],
    version: [
      'connectors[].mirth_version',
      'connectors[].version',
      'plugins[].mirth_version',
      'plugins[].version',
    ],
  },
  'read.global_map': {
    label: ['channel_id', 'keys[].key'],
  },
  'read.global_scripts': {
    fixed: ['digest'],
    code: ['scripts[].code'],
  },
  'read.message_attachment': {
    label: ['attachment_id', 'channel_id', 'type'],
    opaque: ['content_base64'],
  },
  'read.message_content': {
    label: [
      'attachments[].id',
      'attachments[].type',
      'channel_id',
      'connectors[].maps.channel[].key',
      'connectors[].maps.connector[].key',
      'connectors[].maps.response[].key',
      'connectors[].maps.source[].key',
      'server_id',
    ],
    text: [
      'connectors[].errors.postprocessor',
      'connectors[].errors.processing',
      'connectors[].errors.response',
      'connectors[].maps.channel[].value',
      'connectors[].maps.connector[].value',
      'connectors[].maps.response[].value',
      'connectors[].maps.source[].value',
      'connectors[].stages[].content',
    ],
    data_type: ['connectors[].stages[].data_type'],
    name: ['connectors[].connector'],
  },
  'read.message_counts': {
    label: ['channel_id'],
  },
  // M32 R1: channel ids made by the engine; every other field is a number or a fixed code.
  'read.message_lineage': {
    fixed: ['hops[].source_channel_id', 'hops[].target_channel_id'],
  },
  'read.message_list': {
    label: ['messages[].server_id'],
    name: ['messages[].connectors[].connector'],
  },
  'read.message_trace': {
    label: ['channel_id'],
  },
  // M30 L4a: every text of a Safe view is pinned by the view's own strict schema
  // (message-view.ts: a made-up value from its list, a stand-in by its pattern, a value shown
  // as it is by `asIsAllowed`, a name from a fixed list), which JSON Schema cannot say.
  'read.message_view': {
    fixed: [
      'connectors[].view.between[].from_place.segment',
      'connectors[].view.between[].from_stage',
      'connectors[].view.between[].place.segment',
      'connectors[].view.between[].to_stage',
      'connectors[].view.stages[].stage',
      'connectors[].view.stages[].view.findings[].path[]',
      'connectors[].view.stages[].view.findings[].place.segment',
      'connectors[].view.stages[].view.leaves[].path[]',
      'connectors[].view.stages[].view.leaves[].value.value',
      'connectors[].view.stages[].view.message_type',
      'connectors[].view.stages[].view.segments[].fields[].value.value',
      'connectors[].view.stages[].view.segments[].name',
      'connectors[].view.stages[].view.version',
    ],
    label: ['channel_id'],
  },
  // M30 L3: every string is an enum, a channel id or a SQLSTATE (engine-database.ts).
  'read.engine_database': ENGINE_DATABASE_READ_INVENTORY as Listed,
  // M30 L6: confirmed names are `name`; what only an admin is answered is `opaque`.
  ...(SUPPORTING_DATABASE_INVENTORY as Readonly<Record<string, Listed>>),
  'read.pruner_status': {
    state: ['current_state'],
    time: ['last_run', 'next_run'],
  },
  'read.server_details': {
    name: ['server_name'],
    label: ['environment', 'server_id'],
    time: ['build_date'],
    product: ['database.type', 'database.version', 'jvm', 'os.arch', 'os.name'],
    algorithm: ['encryption.algorithm', 'encryption.digest_algorithm'],
    version: ['os.version', 'version'],
    state: ['status'],
    zone: ['time_zone'],
  },
  'read.server_log': {
    label: ['lines[].level', 'lines[].logger'],
    text: ['lines[].message'],
    time: ['lines[].at'],
  },
  'read.server_settings': {
    fixed: ['digest'],
    name: ['fields.serverName'],
    label: ['fields.environmentName'],
    text: ['fields.loginNotificationMessage'],
  },
};

const flat = (listed: Listed): Record<string, SafeKind> =>
  Object.fromEntries(
    (Object.entries(listed) as [SafeKind, readonly string[]][]).flatMap(([kind, paths]) =>
      paths.map((path) => [path, kind] as const),
    ),
  );

/** Scope (a read command or a tool name) -> path -> kind. */
export const SAFE_VIEW_INVENTORY: Readonly<Record<string, Readonly<Record<string, SafeKind>>>> =
  Object.fromEntries(Object.entries(LISTED).map(([scope, listed]) => [scope, flat(listed)]));

/**
 * The evidence of a finding is a map with free keys, and its values are free text to the
 * filter. At these keys (cert.inventory_partial) a value is shown when the whole of it is a
 * word of the list here; anything else at the same key stays free text. The lists are the
 * ones the wire is checked against, so a later code is covered by itself.
 */
export const FINDING_EVIDENCE_WORDS: FixedWords = new Map<string, readonly string[]>([
  ['plugin', CERTIFICATE_PLUGIN_STATES],
  ['keystore_scan', KEYSTORE_SCAN_STATES],
  ['keystore_scan_code', KEYSTORE_SCAN_CODES],
  ['truststore_scan', KEYSTORE_SCAN_STATES],
  ['truststore_scan_code', KEYSTORE_SCAN_CODES],
]);

/** Where a tool's answer holds the evidence of a finding: every map named `evidence`. */
export const findingEvidencePaths = (name: string): string[] =>
  Object.keys(SAFE_VIEW_INVENTORY[name] ?? {})
    .filter((path) => path.endsWith('.evidence.{}'))
    .map((path) => path.slice(0, -'.{}'.length));

const scopes = new Map<string, SafeScope>();

/** The scope of a tool or read, from its JSON Schema (asked for once, then kept). */
export function safeScopeOf(name: string, schema: () => unknown): SafeScope {
  let scope = scopes.get(name);
  if (scope === undefined) {
    let leaves: Map<string, Leaf>;
    const limits = new Map<string, number>();
    try {
      leaves = stringLeaves(schema(), limits);
    } catch {
      leaves = new Map();
    }
    scope = safeScope(
      SAFE_VIEW_INVENTORY[name],
      leaves,
      limits,
      codeViewOpens(name),
      new Map(findingEvidencePaths(name).map((path) => [path, FINDING_EVIDENCE_WORDS])),
    );
    scopes.set(name, scope);
  }
  return scope;
}

export const readJsonSchema = (command: ReadCommand): unknown =>
  z.toJSONSchema(readResultSchemas[command], { io: 'output', unrepresentable: 'any' });

/** A read's result as an agent may see it: what the gateway sends for an agent's read. */
export function safeReadResult<T>(
  command: ReadCommand,
  data: T,
  now?: () => number,
  view: CodeView = 'closed',
): SafeAnswer<T> {
  const safe = safeAnswer(
    data,
    safeScopeOf(command, () => readJsonSchema(command)),
    now,
    view,
  );
  // A write starts only from a whole read: no digest with a cut one (M20 U8a).
  if (safe.cut.length > 0 && WRITE_DIGEST_READS.includes(command)) {
    return { ...safe, value: { ...safe.value, digest: null } };
  }
  return safe;
}

const WRITE_DIGEST_READS: readonly ReadCommand[] = [
  'read.global_scripts',
  'read.configuration_map',
  // M38 C0b.
  'read.connector_settings',
  'read.document_template',
];

// ---------------------------------------------------------------------------------------
// M38 C0a: where an answer did not match its read's field list
// ---------------------------------------------------------------------------------------

/** What was wrong at a place. Fixed words: never a value, never a parser's message. */
export const READ_MISMATCH_KINDS = [
  'text_too_long',
  'list_too_long',
  'number_out_of_range',
  'wrong_type',
  'field_not_listed',
  'value_not_allowed',
  'engine_answer_not_readable',
  'other',
] as const;
export type ReadMismatchKind = (typeof READ_MISMATCH_KINDS)[number];

const MISMATCH_PATH = /^[A-Za-z0-9_.[\]{}-]{1,200}$/;
export const READ_MISMATCH_MAX = 5;

/**
 * What a gateway's failed read carries beside `bad_answer`: the path of field names of each
 * place (`destinations[].filter[].name`) and the kind of the mismatch. A list position is
 * left out and a free key is `{key}`: a path holds the read's own field names only.
 */
export const readMismatchSchema = z.strictObject({
  mismatch: z
    .array(
      z.strictObject({ path: z.string().regex(MISMATCH_PATH), kind: z.enum(READ_MISMATCH_KINDS) }),
    )
    .min(1)
    .max(READ_MISMATCH_MAX),
});
export type ReadMismatch = z.infer<typeof readMismatchSchema>['mismatch'][number];

/** The places of a failed check of a read's answer against its schema. */
export function readMismatches(command: ReadCommand, error: z.ZodError): ReadMismatch[] {
  const scope = safeScopeOf(command, () => readJsonSchema(command));
  const found = new Map<string, ReadMismatch>();
  for (const issue of error.issues) {
    let path = '';
    for (const step of issue.path) {
      if (typeof step === 'number') {
        path += '[]';
        continue;
      }
      const named = path === '' ? String(step) : `${path}.${String(step)}`;
      path = scope.known(named) ? named : path === '' ? '{key}' : `${path}.{key}`;
    }
    const kind = mismatchKind(issue);
    const at = { path: MISMATCH_PATH.test(path) ? path : 'answer', kind };
    if (found.size < READ_MISMATCH_MAX) found.set(`${at.path} ${kind}`, at);
  }
  return [...found.values()];
}

function mismatchKind(issue: z.core.$ZodIssue): ReadMismatchKind {
  if (issue.code === 'too_big' || issue.code === 'too_small') {
    if (issue.code === 'too_big' && issue.origin === 'string') return 'text_too_long';
    if (issue.code === 'too_big' && issue.origin === 'array') return 'list_too_long';
    return 'number_out_of_range';
  }
  if (issue.code === 'invalid_type') return 'wrong_type';
  if (issue.code === 'unrecognized_keys') return 'field_not_listed';
  if (issue.code === 'invalid_value' || issue.code === 'invalid_format') return 'value_not_allowed';
  return 'other';
}

/** The places in words, for a sentence and a log line. Fixed words and field names only. */
export const mismatchWords = (mismatch: readonly ReadMismatch[]): string =>
  mismatch.map(({ path, kind }) => `${path} (${kind.replace(/_/g, ' ')})`).join(', ');

/** Whether a read's answer holds a field that is not `fixed`: text of an engine or a person. */
export function readHoldsFreeText(command: ReadCommand): boolean {
  return Object.values(SAFE_VIEW_INVENTORY[command] ?? {}).some((kind) => kind !== 'fixed');
}
