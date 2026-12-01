/**
 * Shared adapter contract types and boundary parsers for Kache CLI JSON outputs
 * and harness tool inputs. Zero runtime dependencies so the extension loads
 * directly in omp, Pi (pi-bolt), and PiG without a build or install step.
 */

export type Ok<T> = { readonly ok: true; readonly value: T };
export type Err<E> = { readonly ok: false; readonly error: E };
export type Result<T, E> = Ok<T> | Err<E>;

export function ok<T>(value: T): Ok<T> {
  return { ok: true, value };
}

export function err<E>(error: E): Err<E> {
  return { ok: false, error };
}

export interface LeaseHolder {
  readonly pid: number;
  readonly what: string;
  readonly since: number;
}

export interface ConsumerRecord {
  readonly key: string;
  readonly path: string;
  readonly namespace: string;
  readonly ephemeral: boolean;
  readonly state: string;
  readonly orphanedSinceUnix: number | null;
}

export interface BackingStatusRecord {
  readonly namespace: string;
  readonly backing: string;
  readonly exists: boolean;
  readonly adoptionId: number | null;
  readonly backingClass: string;
  readonly liveConsumers: number;
  readonly removedConsumers: number;
  readonly unknownConsumers: number;
  readonly activeLeases: readonly LeaseHolder[];
  readonly eligibleForReap: boolean;
  readonly nextEligibleUnix: number | null;
  readonly reason: string;
}

export interface TargetsStatusReport {
  readonly schemaVersion: number;
  readonly observedUnix: number;
  readonly dryRun: boolean;
  readonly pendingIntents: number;
  readonly consumers: readonly ConsumerRecord[];
  readonly backings: readonly BackingStatusRecord[];
}

export const RECLAIM_OUTCOMES = ["healthy", "preview", "goal-met", "partial", "pending"] as const;
export type ReclaimOutcome = (typeof RECLAIM_OUTCOMES)[number];

export interface ReclaimGoal {
  readonly quotaFreeBytes: number;
  readonly filesystemFreeBytes: number;
}

export interface ReclaimSample {
  readonly volume: string;
  readonly limitingQuota: string | null;
  readonly limitBytes: number;
  readonly quotaUsedBytes: number;
  readonly filesystemFreeBytes: number;
  readonly filesystemCapacityBytes: number;
}

export interface ReclaimTargetCandidate {
  readonly token: string;
  readonly path: string;
  readonly estimatedBytes: number;
  readonly generationAgeSecs: number;
  readonly lastUseSecs: number;
  readonly orphaned: boolean;
  readonly blocked: string | null;
}

export interface ReclaimPreviewReport {
  readonly outcome: ReclaimOutcome;
  readonly goal: ReclaimGoal | null;
  readonly before: ReclaimSample | null;
  readonly after: ReclaimSample | null;
  readonly measuredHeadroomChange: number | null;
  readonly remainingBytes: number | null;
  readonly estimatedTargetBytes: number | null;
  readonly reclaimedTargets: readonly string[];
  readonly targets: readonly ReclaimTargetCandidate[];
  readonly cacheBytesEvicted: number | null;
  readonly notes: readonly string[];
}

export interface LeasedExecInput {
  readonly argv: readonly [string, ...string[]];
  readonly cwd?: string;
  readonly label?: string;
  readonly timeoutMs?: number;
}

export interface TargetStatusInput {
  readonly cwd?: string;
  readonly includeReclaimPreview: boolean;
}

export type ParseError =
  | { readonly kind: "invalid_json"; readonly message: string }
  | { readonly kind: "invalid_shape"; readonly field: string; readonly message: string };

const RECLAIM_OUTCOME_SET: ReadonlySet<string> = new Set(RECLAIM_OUTCOMES);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asNullableString(value: unknown): string | null | undefined {
  if (value === null) return null;
  return asString(value);
}

function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function asBoolean(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

function asNullableNumber(value: unknown): number | null | undefined {
  if (value === null || value === undefined) return null;
  return asNumber(value);
}

function parseLeaseHolder(raw: unknown): Result<LeaseHolder, ParseError> {
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field: "active_leases[]", message: "expected object" });
  }
  const pid = asNumber(raw["pid"]);
  const what = asString(raw["what"]);
  const since = asNumber(raw["since"]);
  if (pid === undefined || what === undefined || since === undefined) {
    return err({
      kind: "invalid_shape",
      field: "active_leases[]",
      message: "expected numeric pid, string what, numeric since",
    });
  }
  return ok({ pid, what, since });
}

function parseConsumer(raw: unknown): Result<ConsumerRecord, ParseError> {
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field: "consumers[]", message: "expected object" });
  }
  const key = asString(raw["key"]);
  const path = asString(raw["path"]);
  const namespace = asString(raw["namespace"]);
  const ephemeral = asBoolean(raw["ephemeral"]) ?? false;
  const orphanedSinceUnix = asNullableNumber(raw["orphaned_since_unix"]);

  let state = "unknown";
  const rawState = raw["state"];
  if (typeof rawState === "string") {
    state = rawState;
  } else if (isRecord(rawState)) {
    state = asString(rawState["state"]) ?? "unknown";
  }

  if (
    key === undefined ||
    path === undefined ||
    namespace === undefined ||
    orphanedSinceUnix === undefined
  ) {
    return err({
      kind: "invalid_shape",
      field: "consumers[]",
      message: "missing required key, path, or namespace",
    });
  }

  return ok({ key, path, namespace, ephemeral, state, orphanedSinceUnix });
}

function parseBacking(raw: unknown): Result<BackingStatusRecord, ParseError> {
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field: "backings[]", message: "expected object" });
  }
  const namespace = asString(raw["namespace"]);
  const backing = asString(raw["backing"]);
  const exists = asBoolean(raw["exists"]);
  const adoptionId = asNullableNumber(raw["adoption_id"]);
  const backingClass = asString(raw["class"]) ?? "ordinary";
  const liveConsumers = asNumber(raw["live_consumers"]) ?? 0;
  const removedConsumers = asNumber(raw["removed_consumers"]) ?? 0;
  const unknownConsumers = asNumber(raw["unknown_consumers"]) ?? 0;
  const eligibleForReap = asBoolean(raw["eligible_for_reap"]) ?? false;
  const nextEligibleUnix = asNullableNumber(raw["next_eligible_unix"]);
  const reason = asString(raw["reason"]) ?? "";

  if (
    namespace === undefined ||
    backing === undefined ||
    exists === undefined ||
    adoptionId === undefined ||
    nextEligibleUnix === undefined
  ) {
    return err({
      kind: "invalid_shape",
      field: "backings[]",
      message: "missing required backing fields",
    });
  }

  const rawLeases = raw["active_leases"];
  const activeLeases: LeaseHolder[] = [];
  if (Array.isArray(rawLeases)) {
    for (const item of rawLeases) {
      const parsed = parseLeaseHolder(item);
      if (!parsed.ok) return parsed;
      activeLeases.push(parsed.value);
    }
  }

  return ok({
    namespace,
    backing,
    exists,
    adoptionId,
    backingClass,
    liveConsumers,
    removedConsumers,
    unknownConsumers,
    activeLeases,
    eligibleForReap,
    nextEligibleUnix,
    reason,
  });
}

/** Parses `kache targets status --json` stdout into a validated `TargetsStatusReport`. */
export function parseTargetsStatusJson(text: string): Result<TargetsStatusReport, ParseError> {
  let decoded: unknown;
  try {
    decoded = JSON.parse(text);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    return err({ kind: "invalid_json", message });
  }

  if (!isRecord(decoded)) {
    return err({ kind: "invalid_shape", field: "root", message: "expected JSON object" });
  }
  const schemaVersion = asNumber(decoded["schema_version"]) ?? 1;
  const report = isRecord(decoded["report"]) ? decoded["report"] : decoded;

  const observedUnix = asNumber(report["observed_unix"]) ?? 0;
  const dryRun = asBoolean(report["dry_run"]) ?? true;
  const pendingIntents = asNumber(report["pending_intents"]) ?? 0;

  const rawConsumers = report["consumers"];
  if (!Array.isArray(rawConsumers)) {
    return err({ kind: "invalid_shape", field: "report.consumers", message: "expected array" });
  }
  const consumers: ConsumerRecord[] = [];
  for (const item of rawConsumers) {
    const parsed = parseConsumer(item);
    if (!parsed.ok) return parsed;
    consumers.push(parsed.value);
  }

  const rawBackings = report["backings"];
  if (!Array.isArray(rawBackings)) {
    return err({ kind: "invalid_shape", field: "report.backings", message: "expected array" });
  }
  const backings: BackingStatusRecord[] = [];
  for (const item of rawBackings) {
    const parsed = parseBacking(item);
    if (!parsed.ok) return parsed;
    backings.push(parsed.value);
  }

  return ok({
    schemaVersion,
    observedUnix,
    dryRun,
    pendingIntents,
    consumers,
    backings,
  });
}

function parseReclaimGoal(raw: unknown): Result<ReclaimGoal, ParseError> {
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field: "goal", message: "expected object or null" });
  }
  const quotaFreeBytes = asNumber(raw["quota_free_bytes"]);
  const filesystemFreeBytes = asNumber(raw["filesystem_free_bytes"]);
  if (quotaFreeBytes === undefined || filesystemFreeBytes === undefined) {
    return err({
      kind: "invalid_shape",
      field: "goal",
      message: "expected numeric quota_free_bytes and filesystem_free_bytes",
    });
  }
  return ok({ quotaFreeBytes, filesystemFreeBytes });
}

function parseReclaimSample(raw: unknown, field: string): Result<ReclaimSample, ParseError> {
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field, message: "expected object or null" });
  }
  const volume = asString(raw["volume"]);
  const limitingQuota = asNullableString(raw["limiting_quota"]);
  const limitBytes = asNumber(raw["limit_bytes"]);
  const quotaUsedBytes = asNumber(raw["quota_used_bytes"]);
  const filesystemFreeBytes = asNumber(raw["filesystem_free_bytes"]);
  const filesystemCapacityBytes = asNumber(raw["filesystem_capacity_bytes"]);

  if (
    volume === undefined ||
    limitingQuota === undefined ||
    limitBytes === undefined ||
    quotaUsedBytes === undefined ||
    filesystemFreeBytes === undefined ||
    filesystemCapacityBytes === undefined
  ) {
    return err({
      kind: "invalid_shape",
      field,
      message:
        "expected volume, limiting_quota, limit_bytes, quota_used_bytes, filesystem_free_bytes, filesystem_capacity_bytes",
    });
  }

  return ok({
    volume,
    limitingQuota,
    limitBytes,
    quotaUsedBytes,
    filesystemFreeBytes,
    filesystemCapacityBytes,
  });
}

function parseReclaimTarget(raw: unknown): Result<ReclaimTargetCandidate, ParseError> {
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field: "targets[]", message: "expected object" });
  }
  const token = asString(raw["token"]);
  const path = asString(raw["path"]);
  const estimatedBytes = asNumber(raw["estimated_bytes"]);
  const generationAgeSecs = asNumber(raw["generation_age_secs"]);
  const lastUseSecs = asNumber(raw["last_use_secs"]);
  const orphaned = asBoolean(raw["orphaned"]);
  const blocked = asNullableString(raw["blocked"]);

  if (
    token === undefined ||
    path === undefined ||
    estimatedBytes === undefined ||
    generationAgeSecs === undefined ||
    lastUseSecs === undefined ||
    orphaned === undefined ||
    blocked === undefined
  ) {
    return err({
      kind: "invalid_shape",
      field: "targets[]",
      message:
        "expected token, path, estimated_bytes, generation_age_secs, last_use_secs, orphaned, blocked",
    });
  }

  return ok({
    token,
    path,
    estimatedBytes,
    generationAgeSecs,
    lastUseSecs,
    orphaned,
    blocked,
  });
}

/**
 * Parses `kache reclaim --dry-run --json` stdout matching Rust `reclaim::Report`
 * and its local-only preview fallback (`goal: null, before: null, after: null`).
 */
export function parseReclaimPreviewJson(text: string): Result<ReclaimPreviewReport, ParseError> {
  let decoded: unknown;
  try {
    decoded = JSON.parse(text);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    return err({ kind: "invalid_json", message });
  }

  if (!isRecord(decoded)) {
    return err({ kind: "invalid_shape", field: "root", message: "expected JSON object" });
  }

  const rawOutcome = asString(decoded["outcome"]);
  if (rawOutcome === undefined || !RECLAIM_OUTCOME_SET.has(rawOutcome)) {
    return err({
      kind: "invalid_shape",
      field: "outcome",
      message: `expected one of ${RECLAIM_OUTCOMES.join(", ")}`,
    });
  }
  const outcome = rawOutcome as ReclaimOutcome;

  let goal: ReclaimGoal | null = null;
  if (decoded["goal"] !== null && decoded["goal"] !== undefined) {
    const parsedGoal = parseReclaimGoal(decoded["goal"]);
    if (!parsedGoal.ok) return parsedGoal;
    goal = parsedGoal.value;
  }

  let before: ReclaimSample | null = null;
  if (decoded["before"] !== null && decoded["before"] !== undefined) {
    const parsedBefore = parseReclaimSample(decoded["before"], "before");
    if (!parsedBefore.ok) return parsedBefore;
    before = parsedBefore.value;
  }

  let after: ReclaimSample | null = null;
  if (decoded["after"] !== null && decoded["after"] !== undefined) {
    const parsedAfter = parseReclaimSample(decoded["after"], "after");
    if (!parsedAfter.ok) return parsedAfter;
    after = parsedAfter.value;
  }

  const measuredHeadroomChange = asNullableNumber(decoded["measured_headroom_change"]);
  const remainingBytes = asNullableNumber(decoded["remaining_bytes"]);
  const estimatedTargetBytes = asNullableNumber(decoded["estimated_target_bytes"]);
  const cacheBytesEvicted = asNullableNumber(decoded["cache_bytes_evicted"]);

  if (
    measuredHeadroomChange === undefined ||
    remainingBytes === undefined ||
    estimatedTargetBytes === undefined ||
    cacheBytesEvicted === undefined
  ) {
    return err({
      kind: "invalid_shape",
      field: "root",
      message: "expected numeric or null metric fields",
    });
  }

  const rawTargets = decoded["targets"];
  if (!Array.isArray(rawTargets)) {
    return err({ kind: "invalid_shape", field: "targets", message: "expected array" });
  }
  const targets: ReclaimTargetCandidate[] = [];
  for (const item of rawTargets) {
    const parsed = parseReclaimTarget(item);
    if (!parsed.ok) return parsed;
    targets.push(parsed.value);
  }

  const rawReclaimed = decoded["reclaimed_targets"];
  const reclaimedTargets: string[] = [];
  if (rawReclaimed !== undefined) {
    if (!Array.isArray(rawReclaimed)) {
      return err({ kind: "invalid_shape", field: "reclaimed_targets", message: "expected array" });
    }
    for (const item of rawReclaimed) {
      if (typeof item !== "string") {
        return err({
          kind: "invalid_shape",
          field: "reclaimed_targets[]",
          message: "expected string path",
        });
      }
      reclaimedTargets.push(item);
    }
  }

  const rawNotes = decoded["notes"];
  if (!Array.isArray(rawNotes)) {
    return err({ kind: "invalid_shape", field: "notes", message: "expected array" });
  }
  const notes: string[] = [];
  for (const item of rawNotes) {
    if (typeof item !== "string") {
      return err({ kind: "invalid_shape", field: "notes[]", message: "expected string" });
    }
    notes.push(item);
  }

  return ok({
    outcome,
    goal,
    before,
    after,
    measuredHeadroomChange,
    remainingBytes,
    estimatedTargetBytes,
    reclaimedTargets,
    targets,
    cacheBytesEvicted,
    notes,
  });
}

/** Computes effective headroom matching Rust `reclaim::policy::Sample::headroom`. */
export function sampleHeadroomBytes(sample: ReclaimSample): number {
  const quotaFree = Math.max(0, sample.limitBytes - sample.quotaUsedBytes);
  return Math.min(sample.filesystemFreeBytes, quotaFree);
}

/** Validates structured parameters for the `kache_leased_exec` tool. */
export function parseLeasedExecInput(raw: unknown): Result<LeasedExecInput, ParseError> {
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field: "params", message: "expected object" });
  }
  const rawArgv = raw["argv"];
  if (!Array.isArray(rawArgv) || rawArgv.length === 0) {
    return err({
      kind: "invalid_shape",
      field: "argv",
      message: "expected non-empty string array (structured arguments, no shell string)",
    });
  }
  const argv: string[] = [];
  for (let i = 0; i < rawArgv.length; i++) {
    const part = rawArgv[i];
    if (typeof part !== "string") {
      return err({
        kind: "invalid_shape",
        field: `argv[${i}]`,
        message: "every argument must be a string",
      });
    }
    argv.push(part);
  }
  const [first, ...rest] = argv;
  if (first === undefined || first.trim().length === 0) {
    return err({
      kind: "invalid_shape",
      field: "argv[0]",
      message: "executable must be non-empty",
    });
  }

  const rawCwd = raw["cwd"];
  if (rawCwd !== undefined && (typeof rawCwd !== "string" || rawCwd.trim().length === 0)) {
    return err({ kind: "invalid_shape", field: "cwd", message: "cwd must be a non-empty string" });
  }

  const rawLabel = raw["label"];
  if (rawLabel !== undefined && (typeof rawLabel !== "string" || rawLabel.trim().length === 0)) {
    return err({
      kind: "invalid_shape",
      field: "label",
      message: "label must be a non-empty string",
    });
  }

  const rawTimeout = raw["timeout_ms"];
  if (
    rawTimeout !== undefined &&
    (typeof rawTimeout !== "number" || !Number.isFinite(rawTimeout) || rawTimeout <= 0)
  ) {
    return err({
      kind: "invalid_shape",
      field: "timeout_ms",
      message: "timeout_ms must be a positive number",
    });
  }

  const result: LeasedExecInput = {
    argv: [first, ...rest],
    ...(rawCwd !== undefined ? { cwd: rawCwd } : {}),
    ...(rawLabel !== undefined ? { label: rawLabel } : {}),
    ...(rawTimeout !== undefined ? { timeoutMs: Math.floor(rawTimeout) } : {}),
  };
  return ok(result);
}

/** Validates structured parameters for the `kache_target_status` tool. */
export function parseTargetStatusInput(raw: unknown): Result<TargetStatusInput, ParseError> {
  if (raw === undefined || raw === null) {
    return ok({ includeReclaimPreview: true });
  }
  if (!isRecord(raw)) {
    return err({ kind: "invalid_shape", field: "params", message: "expected object" });
  }
  const rawCwd = raw["cwd"];
  if (rawCwd !== undefined && (typeof rawCwd !== "string" || rawCwd.trim().length === 0)) {
    return err({ kind: "invalid_shape", field: "cwd", message: "cwd must be a non-empty string" });
  }
  const rawPreview = raw["include_reclaim_preview"];
  if (rawPreview !== undefined && typeof rawPreview !== "boolean") {
    return err({
      kind: "invalid_shape",
      field: "include_reclaim_preview",
      message: "must be a boolean",
    });
  }
  return ok({
    ...(rawCwd !== undefined ? { cwd: rawCwd } : {}),
    includeReclaimPreview: rawPreview ?? true,
  });
}
