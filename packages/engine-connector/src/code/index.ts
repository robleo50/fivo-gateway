// `@fivo/engine-connector/code`: reading channel code. Pure: no network, no clock, no log and no
// Node module, so that a bundle for the browser can hold it (M35 O2).
export * from './address';
export * from './names';
export * from './tokens';
export { codeUsesInPieces, readCodeUses } from './uses';
export {
  channelCodeInPieces,
  channelCodeOf,
  configurationValues,
  globalScripts,
  linkedTemplates,
  placeKey,
  readChannelCode,
  templateSet,
} from './from-definition';
export type { ChannelCode, SharedCode, TemplateLibrary, TemplateSet } from './from-definition';
export type {
  ChannelScriptKind,
  CodeUsesInput,
  ConnectorInput,
  GlobalScriptKind,
  StepInput,
  StepType,
  TemplateInput,
} from './uses';
export {
  CODE_READER_VERSION,
  checkedResult,
  NOT_KNOWN_REASONS,
  NOT_READ_REASONS,
  OPERATIONS,
  RESULT_LIMITS,
  SCRIPT_KINDS,
  USE_KINDS,
} from './result';
export type {
  AddressParts,
  CodeUse,
  CodeUses,
  NotKnownReason,
  NotReadReason,
  Operation,
  ScriptKind,
  ScriptPlace,
  ScriptRead,
  UseKind,
} from './result';
