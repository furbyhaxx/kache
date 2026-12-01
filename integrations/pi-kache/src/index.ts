/**
 * Optional Kache harness adapter entry point for omp, Pi (pi-bolt), and PiG.
 */

import { type HarnessApi, registerKacheAdapter } from "./adapter.ts";

export {
  type AdapterOptions,
  type HarnessApi,
  type HarnessCommandDefinition,
  type HarnessContext,
  type HarnessToolDefinition,
  type HarnessToolResult,
  registerKacheAdapter,
} from "./adapter.ts";
export {
  type BackingStatusRecord,
  type ConsumerRecord,
  type LeasedExecInput,
  type LeaseHolder,
  type ParseError,
  parseLeasedExecInput,
  parseReclaimPreviewJson,
  parseTargetStatusInput,
  parseTargetsStatusJson,
  RECLAIM_OUTCOMES,
  type ReclaimGoal,
  type ReclaimOutcome,
  type ReclaimPreviewReport,
  type ReclaimSample,
  type ReclaimTargetCandidate,
  type Result,
  sampleHeadroomBytes,
  type TargetStatusInput,
  type TargetsStatusReport,
} from "./contract.ts";
export { type CwdError, resolveCheckoutRoot, resolveWorkingDirectory } from "./cwd.ts";
export { formatLeasedExecResult, formatTargetStatus } from "./format.ts";
export {
  type IdentifyInput,
  identifySession,
  identifySessionFromContext,
  resolveHostHarnessPid,
  type SessionIdentity,
} from "./identity.ts";
export {
  type KacheCliError,
  type LeasedExecRequest,
  type LeasedExecResult,
  matchCheckoutTarget,
  type ReclaimPreviewOutcome,
  readReclaimPreview,
  readTargetsStatus,
  reportSession,
  resolveKacheBin,
  runLeasedExec,
  type SessionReportAction,
  type SessionReportOutcome,
  type SessionReportRequest,
  type TargetStatusMatch,
} from "./kache-cli.ts";

export default function kacheHarnessAdapter(pi: HarnessApi): void {
  registerKacheAdapter(pi);
}
