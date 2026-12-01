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
  readonly generationAgeSeconds: number | null;
  readonly lastUseUnix: number | null;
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

export interface ReclaimSkippedEntry {
  readonly path: string;
  readonly reason: string;
  readonly nextEligibleUnix: number | null;
}

export interface ReclaimPreviewReport {
  readonly outcome: string;
  readonly limitingVolume: string | null;
  readonly goalBytes: number | null;
  readonly beforeHeadroomBytes: number | null;
  readonly afterHeadroomBytes: number | null;
  readonly estimatedReclaimableBytes: number | null;
  readonly cacheBytesEvicted: number | null;
  readonly shortfallBytes: number | null;
  readonly skipped: readonly ReclaimSkippedEntry[];
  readonly raw: Readonly<Record<string, unknown>>;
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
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
  const generationAgeSeconds = asNullableNumber(raw["generation_age_seconds"]);
  const lastUseUnix = asNullableNumber(raw["last_use_unix"]);
  const reason = asString(raw["reason"]) ?? "";

  if (
    namespace === undefined ||
    backing === undefined ||
    exists === undefined ||
    adoptionId === undefined ||
    nextEligibleUnix === undefined ||
    generationAgeSeconds === undefined ||
    lastUseUnix === undefined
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
    generationAgeSeconds,
    lastUseUnix,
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

/** Parses `kache reclaim --dry-run --json` stdout into a validated `ReclaimPreviewReport`. */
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
  const report = isRecord(decoded["report"]) ? decoded["report"] : decoded;

  const outcome = asString(report["outcome"]) ?? "unknown";
  const limitingVolume =
    asString(report["limiting_volume"]) ??
    asString(report["limiting_quota"]) ??
    asString(report["volume"]) ??
    null;
  const goalBytes = asNumber(report["goal_bytes"]) ?? asNumber(report["goal"]) ?? null;
  const beforeHeadroomBytes = asNumber(report["before_headroom_bytes"]) ?? null;
  const afterHeadroomBytes = asNumber(report["after_headroom_bytes"]) ?? null;
  const estimatedReclaimableBytes =
    asNumber(report["estimated_reclaimable_bytes"]) ?? asNumber(report["estimated_bytes"]) ?? null;
  const cacheBytesEvicted = asNumber(report["cache_bytes_evicted"]) ?? null;
  const shortfallBytes =
    asNumber(report["shortfall_bytes"]) ?? asNumber(report["residual_shortfall_bytes"]) ?? null;

  const skipped: ReclaimSkippedEntry[] = [];
  const rawSkipped = report["skipped"] ?? report["skipped_paths"];
  if (Array.isArray(rawSkipped)) {
    for (const item of rawSkipped) {
      if (!isRecord(item)) continue;
      const path = asString(item["path"]) ?? asString(item["backing"]);
      const reason = asString(item["reason"]);
      if (path !== undefined && reason !== undefined) {
        const nextEligibleUnix = asNumber(item["next_eligible_unix"]) ?? null;
        skipped.push({ path, reason, nextEligibleUnix });
      }
    }
  }

  return ok({
    outcome,
    limitingVolume,
    goalBytes,
    beforeHeadroomBytes,
    afterHeadroomBytes,
    estimatedReclaimableBytes,
    cacheBytesEvicted,
    shortfallBytes,
    skipped,
    raw: report,
  });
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
