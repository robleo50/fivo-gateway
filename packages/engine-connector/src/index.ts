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
  CONTROL_ACTIONS,
  RuntimeAllowList,
  RuntimeAllowListError,
  runtimeCalls,
} from './runtime-allowlist';
export type { ControlAction } from './runtime-allowlist';
export { EngineBackoffError, EngineCallError, EngineSession, SessionPool } from './session';
export type { EngineCredentials, EngineSessionOptions, EngineTarget } from './session';
export { PinMismatchError, connectPinned, normalizeFingerprint } from './pin';
export { DISCOVER_FAILURES, DiscoverError, discoverEngine, readPeerFingerprint } from './discover';
export type { DiscoverFailure, DiscoverOptions, DiscoveredEngine } from './discover';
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
