/**
 * Connector to integration engines (Mirth Connect first).
 *
 * M1: a Mirth 4.5.2 REST client with certificate pinning and a per-phase allow-list, and the
 * engine probe built on it. M4: the per-engine session pool and the runtime allow-list the
 * gateway uses.
 */
export const PACKAGE_NAME = '@fivo/engine-connector';

export { AllowList, AllowListError, ForeignChannelError, allowedCalls } from './allowlist';
export type { AllowedCall, BodyKind, Method, Phase, RequestSpec } from './allowlist';
export { MirthClient, parseTarget } from './client';
export type { MirthClientOptions, MirthResponse, RequestGate } from './client';
export {
  CONNECTOR_ACTIONS,
  CONTROL_ACTIONS,
  INITIAL_STATE_VALUES,
  META_DATA_ID_MAX,
  connectorMapXml,
  isMessageId,
  isMetaDataId,
  RuntimeAllowList,
  RuntimeAllowListError,
  STORE_WRITE_CALLS,
  storeBodyFits,
  runtimeCalls,
} from './runtime-allowlist';
export type { ConnectorAction, ControlAction, InitialStateValue } from './runtime-allowlist';
// M10 AC2a: the live read tools (calls, allow-list part, field lists, masking).
export { READ_CALLS, READ_CATALOGUE, READ_NAMES, matchReadCall, readCalls } from './read-calls';
export type { QueryRule, ReadCall, ReadCallKey, ReadName, SensitiveReadName } from './read-calls';
export {
  ReadError,
  inventoryReader,
  maskMapKey,
  rawPluginStores,
  readPluginCertificates,
  runRead,
} from './reads/run';
// M15: the certificate stores with their key material, for the gateway's renewal runner only.
export {
  KEYED_STORE_MAX_ENTRIES,
  KeyedStoreError,
  parseKeyedStore,
  readKeyedStores,
} from './reads/certificate-keys';
export type { KeyedStoreEntry, KeyedStoreErrorCode, KeyedStores } from './reads/certificate-keys';
// M13 CC3: certificate metadata (the PEM is parsed on the gateway and dropped).
export { certificateFields, novamapStore } from './reads/certificates';
export type { CertificateFields, NovamapCertificate } from './reads/certificates';
// M11 IS1: the inventory read and its secret and code filter.
export {
  INVENTORY_DETAIL_CALLS,
  INVENTORY_LIST_CALLS,
  channelFacts,
  readChannelFacts,
  readInventoryList,
} from './reads/inventory';
export type { FactsReader, InventoryList } from './reads/inventory';
// M13 CC4: the reads of the access pass (users, events by id window, pruner settings).
export { accessReader } from './reads/run';
export {
  ACCESS_CALLS,
  readEngineUsers,
  readEventHead,
  readEventWindow,
  readLifecycleBacklog,
  readPrunerSettings,
} from './reads/access';
export type {
  AccessReader,
  EngineEventRead,
  EngineUserRead,
  PrunerSettingsRead,
} from './reads/access';
export { ACCESS_CATALOGUE } from './read-calls';
// M32 R1: the calls to an engine's Fivo plugin (engine-plugin-watch).
export { PLUGIN_CATALOGUE } from './read-calls';
export { pluginReader } from './reads/run';
export {
  PLUGIN_PASS_CALLS,
  findEnginePlugin,
  readPluginRecords,
  readPluginStatus,
} from './reads/plugin';
export type { PluginReader } from './reads/plugin';
export {
  PLUGIN_RULES_BODY_KIND,
  PLUGIN_RULES_CALL,
  PLUGIN_RULES_ENTRY,
  PLUGIN_RULES_MAX_BYTES,
  PLUGIN_RULES_PATH,
  pluginRulesBodyFits,
  pluginRulesRequest,
} from './plugin-calls';
// M17 F1: the saved revision of a channel and the channels' last-modified times.
export { channelModifiedTimesOf, channelRevisionOf } from './reads/deployment';
export {
  AUTH_TYPE_NAMES,
  CODE_NAME_PARTS,
  SECRET_NAME_PARTS,
  deniedName,
  filterProperties,
  safeText,
  safeUrl,
  stripUrl,
} from './reads/inventory-filter';
export type { FilteredProperty } from './reads/inventory-filter';
export type { ReadErrorCode, ReadLimits, ReadTransport } from './reads/run';
// M10 AC5: backups (whole definitions for the hub's encrypted store) and their masked compare.
export { BACKUP_CATALOGUE } from './read-calls';
export type { BackupName } from './read-calls';
export { runBackup } from './reads/backup';
export {
  DEFINITION_READ_KEYS,
  fetchChannelDefinition,
  fetchDefinition,
  fetchDefinitionTree,
} from './reads/definition-read';
export type {
  ChannelDefinitionRead,
  DefinitionRead,
  DefinitionReadKey,
} from './reads/definition-read';
// M20: every definition write goes out as XML, through one helper.
export { DefinitionJsonError, definitionJsonToXml } from './writes/definition-json-xml';
export type { DefinitionJsonErrorCode, DefinitionJsonOptions } from './writes/definition-json-xml';
export type { ChannelNotTaken } from './writes/channel-guard';
export {
  DEFINITION_WRITE_CALLS,
  DEFINITION_WRITE_KINDS,
  DefinitionWriteError,
  definitionWriteXml,
  sendDefinition,
  storedDiffers,
  wireFailureCode,
} from './writes/definition-write';
export type {
  DefinitionWriteAnswer,
  DefinitionWriteCall,
  DefinitionWriteErrorCode,
  DefinitionWriteOptions,
  DefinitionWriteTarget,
} from './writes/definition-write';
export {
  DEFINITION_XML_MAX_DEPTH,
  DefinitionXmlError,
  definitionXmlToJson,
  definitionXmlToTree,
} from './reads/definition-xml';
export type { XmlNode } from './reads/definition-xml';
export {
  DEFINITION_MASK,
  DEFINITION_MASKED_PATHS,
  DEFINITION_MASKING,
  isDefinitionSecretKey,
  maskChannelDefinition,
  runChannelDefinitionRead,
} from './reads/definition';
export type { DefinitionReadAnswer, MaskedDefinition } from './reads/definition';
// M10 AC6a: a person's rollback from a stored backup (the one call that changes a definition).
export { RollbackError, runChannelRollback, runDefinitionUpdate } from './rollback';
export type { RollbackAnswer, RollbackErrorCode, UpdateTarget } from './rollback';
// M40 slice 4: a person's change of a channel's pruning limits.
export {
  applyPruningLimits,
  PruningLimitsError,
  readPruningLimits,
  readPruningSettings,
  runPruningLimits,
} from './pruning-limits';
export type {
  ChannelPruningLimits,
  PruningLimitsAnswer,
  PruningLimitsErrorCode,
} from './pruning-limits';
export { EditError, applyChannelEdits, applyTemplateEdit, readTemplateCode } from './edits';
// M20 U5a: a person's save of a channel, masks restored from the engine's own definition.
export {
  ChannelSaveError,
  MaskWithoutSourceError,
  SECRET_ROUTE_HARMLESS_KEYS,
  SECRET_ROUTE_KEYS,
  SecretRouteChangedError,
  hasMaskWithoutSource,
  maskWithoutSourcePlace,
  isSampleTemplateKey,
  numbersKept,
  restoreMaskedDefinition,
  runChannelSave,
  xmlNumbersKept,
  secretRouteChanges,
} from './channel-save';
export type { ChannelSaveAnswer, ChannelSaveErrorCode, SecretRoutePlace } from './channel-save';
// M20 U8a: an engine's global scripts and configuration map.
export {
  GLOBAL_SCRIPT_KEYS,
  SETTINGS_PATHS,
  SettingsError,
  configurationMapBody,
  configurationMapSha256,
  configurationMapViewSha256,
  globalScriptsBody,
  globalScriptsSha256,
  globalScriptsViewSha256,
  parseConfigurationMap,
  parseGlobalScripts,
  readSettings,
  restoreConfigurationMap,
  restoreGlobalScripts,
  runSettingsRollback,
  runSettingsUpdate,
  settingsSha256,
} from './engine-settings';
export type {
  MapEntry,
  ScriptSet,
  SettingsErrorCode,
  SettingsKind,
  SettingsUpdate,
  SettingsWriteAnswer,
} from './engine-settings';
// M20 U8c: the engine's six named server settings (read, backup, save, rollback).
export {
  parseServerSettingsBackup,
  runServerSettingsBackup,
  runServerSettingsRead,
  runServerSettingsRollback,
  runServerSettingsUpdate,
  SERVER_SETTINGS_BODY_KIND,
  SERVER_SETTINGS_ELEMENTS,
  SERVER_SETTINGS_PATH,
  serverSettingsBackupText,
  serverSettingsBodyFits,
  ServerSettingsError,
  serverSettingsOfXml,
  serverSettingsSha256,
  serverSettingsViewSha256,
  serverSettingsXml,
  UPDATE_SERVER_SETTINGS_CALL,
} from './server-settings';
export type {
  ServerSettingsElement,
  ServerSettingsErrorCode,
  ServerSettingsFlags,
  ServerSettingsState,
  ServerSettingsValues,
  ServerSettingsWriteAnswer,
  ServerSettingsWriteHooks,
} from './server-settings';
// M20 U8c: one engine alert (read, backup, change, switch, create, rollback).
export {
  ALERTS_PATH,
  CREATE_ENGINE_ALERT_CALL,
  DISABLE_ENGINE_ALERT_CALL,
  ENABLE_ENGINE_ALERT_CALL,
  ENGINE_ALERT_BODY_KIND,
  engineAlertBackupText,
  engineAlertBodyFits,
  EngineAlertError,
  engineAlertOfXml,
  engineAlertSha256,
  engineAlertViewSha256,
  mergeEngineAlertXml,
  newEngineAlertXml,
  parseEngineAlertBackup,
  runEngineAlertBackup,
  runEngineAlertCreate,
  runEngineAlertRead,
  runEngineAlertRollback,
  runEngineAlertSetEnabled,
  runEngineAlertUpdate,
  UPDATE_ENGINE_ALERT_CALL,
} from './engine-alerts';
export type {
  EngineAlertErrorCode,
  EngineAlertReadOnly,
  EngineAlertValue,
  EngineAlertView,
  EngineAlertWriteAnswer,
  EngineAlertWriteHooks,
} from './engine-alerts';
// M10 AC6b2b: an agent's import of a new channel (the one call that creates a channel).
export { ImportError, readChannelDefinition, runChannelImport } from './import';
export type { ChannelDefinitionFacts, ChannelDefinitionProblem, ImportErrorCode } from './import';
// M20 U5c: a person's create of a channel (new, clone, import) through the same call.
export { ChannelCreateError, runChannelCreate } from './channel-create';
export type {
  ChannelCreateAnswer,
  ChannelCreateErrorCode,
  ChannelCreateInput,
} from './channel-create';
export type { CodePiece } from './reads/channel';
export type { CodeEdit, EditErrorCode } from './edits';
// M16: one connector's TLS settings of the certificate plugin, in a stored definition.
export {
  applyTlsAssignment,
  onlyTlsChanged,
  planTlsAssignment,
  readConnectorTls,
  tlsAssignmentRule,
} from './tls-settings';
export type {
  ConnectorTls,
  DormantSetting,
  TlsAssignment,
  TlsAssignmentRefusal,
  TlsCheckMode,
  TlsConnectorType,
  TlsSettings,
  TlsSide,
  TlsTrustFacts,
} from './tls-settings';
export type { BackupAnswer, BackupLimits } from './reads/backup';
export {
  COMPARE_LIMITS,
  compareChannelDefinitions,
  compareCodeTemplateDefinitions,
  lineDiff,
} from './reads/compare';
export type { CodeChange, DefinitionComparison, DiffLine } from './reads/compare';
export { HIDDEN_PREFIX, MASK, maskCode, maskText, maskedLinesKept } from './reads/mask';
export type { HiddenText } from './reads/mask';
export {
  CertificateStoreWriter,
  EngineBackoffError,
  EngineCallError,
  EngineSession,
  SessionPool,
} from './session';
export type {
  EngineCredentials,
  EngineSessionOptions,
  EngineTarget,
  StoreWriteEntry,
  StoreWriteOutcome,
} from './session';
export { PinMismatchError, connectPinned, normalizeFingerprint } from './pin';
export { DISCOVER_FAILURES, DiscoverError, discoverEngine, readPeerFingerprint } from './discover';
export type { DiscoverFailure, DiscoverOptions, DiscoveredEngine } from './discover';
export { engineFamilyFromConnectors } from './engine-family';
export type { EngineFamilyEvidence } from './engine-family';
export { parseXStreamMap } from './reads/xstream-map';
export type { MapPair, MapValueType } from './reads/xstream-map';
export { PROBE_CHANNEL_NAME, PROBE_MESSAGES, probeChannelXml } from './probe-channel';
export { ProbeError, ServerIdMismatchError, runProbe } from './probe';
export type { ProbeOptions, ProbeResult } from './probe';
export { Recorder } from './recorder';
export { toShape } from './shape';
export type { Shape } from './shape';
export {
  CHANNEL_STATES_SEEN,
  CONNECTOR_STATUSES_SEEN,
  channelStatisticsResponseSchema,
  channelStatisticsSchema,
  channelStatusResponseSchema,
  channelStatusesResponseSchema,
  connectorMessageSchema,
  connectorStatusSchema,
  dashboardStatusSchema,
  messageSchema,
  messageSearchResponseSchema,
  mirthDateSchema,
  mirthList,
  normalizeMirthList,
  serverIdSchema,
  serverVersionSchema,
  statisticsMapSchema,
  systemStatsResponseSchema,
} from './contract';
export type {
  ChannelStatistics,
  ConnectorMessage,
  ConnectorStatus,
  DashboardStatus,
  Message,
  MirthDate,
  SystemStats,
} from './contract';
export { matchMessageWriteCall, messageWriteCalls } from './message-write-calls';
export { importXmlProblem } from './message-import-xml';
export {
  channelDestinations,
  countMessages,
  importMessage,
  messageFilterQuery,
  removeAll,
  removeFiltered,
  removeOne,
  reprocessFiltered,
  reprocessOne,
  sendMessage,
} from './message-writes';
export type { MessageFilterArgs } from './message-writes';
