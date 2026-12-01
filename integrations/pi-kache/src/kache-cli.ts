/**
 * Process boundary to the local `kache` CLI.
 *
 * Security & policy invariants:
 * - Always executes `kache` directly with `shell: false` (never shell interpolation).
 * - Only invokes read-only inspection (`targets status --json`, `reclaim --dry-run --json`),
 *   explicit process-lifetime leasing (`targets lease -- <argv>`), and session attribution
 *   (`reclaim-session`). Never invokes deletion or cache-cleaning commands.
 */

import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import {
  type BackingStatusRecord,
  type ConsumerRecord,
  err,
  ok,
  type ParseError,
  parseReclaimPreviewJson,
  parseTargetsStatusJson,
  type ReclaimPreviewReport,
  type Result,
  type TargetsStatusReport,
} from "./contract.ts";

const execFileAsync = promisify(execFile);

const DEFAULT_CLI_TIMEOUT_MS = 10_000;
const DEFAULT_SESSION_TIMEOUT_MS = 1_500;
const DEFAULT_LEASE_TIMEOUT_MS = 300_000;
const KILL_GRACE_MS = 2_000;
const MAX_JSON_BUFFER_BYTES = 8 * 1024 * 1024;
const MAX_CAPTURE_BYTES = 256 * 1024;
const UNSUPPORTED_SUBCOMMAND_RE = /unrecognized subcommand|unknown subcommand|unexpected argument/i;

export type SessionReportAction = "start" | "end";

export interface SessionReportRequest {
  readonly kacheBin?: string;
  readonly cwd: string;
  readonly sessionId: string;
  readonly parentId?: string;
  readonly pid?: number;
  readonly action: SessionReportAction;
  readonly timeoutMs?: number;
}

export type SessionReportOutcome =
  | { readonly kind: "reported" }
  | { readonly kind: "unsupported"; readonly detail: string };

export type KacheCliError =
  | { readonly kind: "binary_missing"; readonly bin: string }
  | { readonly kind: "exit_error"; readonly code: number | null; readonly stderr: string }
  | { readonly kind: "spawn_error"; readonly message: string }
  | { readonly kind: "parse_error"; readonly parseError: ParseError };

export interface LeasedExecRequest {
  readonly kacheBin?: string;
  readonly cwd: string;
  readonly argv: readonly [string, ...string[]];
  readonly label?: string;
  readonly timeoutMs?: number;
  readonly signal?: AbortSignal;
}

export interface LeasedExecResult {
  readonly cwd: string;
  readonly argv: readonly [string, ...string[]];
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly timedOut: boolean;
  readonly aborted: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly stdoutTruncated: boolean;
  readonly stderrTruncated: boolean;
}

export interface TargetStatusMatch {
  readonly checkoutPath: string;
  readonly consumer: ConsumerRecord | null;
  readonly backing: BackingStatusRecord | null;
  readonly report: TargetsStatusReport;
}

export type ReclaimPreviewOutcome =
  | { readonly kind: "available"; readonly report: ReclaimPreviewReport }
  | { readonly kind: "unsupported"; readonly detail: string };

export function resolveKacheBin(
  override?: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const candidate = override ?? env["KACHE_BIN"];
  if (candidate && candidate.trim().length > 0) return candidate.trim();
  return "kache";
}

function extractExecFailure(error: unknown, bin: string): KacheCliError {
  if (typeof error === "object" && error !== null) {
    const record = error as {
      readonly code?: unknown;
      readonly stderr?: unknown;
      readonly message?: unknown;
    };
    if (record.code === "ENOENT") {
      return { kind: "binary_missing", bin };
    }
    const stderr = typeof record.stderr === "string" ? record.stderr.trim() : "";
    const code = typeof record.code === "number" ? record.code : null;
    if (code !== null || stderr.length > 0) {
      return { kind: "exit_error", code, stderr };
    }
    if (typeof record.message === "string") {
      return { kind: "spawn_error", message: record.message };
    }
  }
  return { kind: "spawn_error", message: String(error) };
}

/**
 * Reports a session start or end association to the owner-local Kache daemon via
 * `kache reclaim-session --session <id> [--parent <id>] [--pid <pid>] [--end]`.
 */
export async function reportSession(
  request: SessionReportRequest,
): Promise<Result<SessionReportOutcome, KacheCliError>> {
  const bin = resolveKacheBin(request.kacheBin);
  const args: string[] = ["reclaim-session", "--session", request.sessionId];
  if (request.parentId !== undefined) {
    args.push("--parent", request.parentId);
  }
  if (request.pid !== undefined) {
    args.push("--pid", String(request.pid));
  }
  if (request.action === "end") {
    args.push("--end");
  }

  try {
    await execFileAsync(bin, args, {
      cwd: request.cwd,
      timeout: request.timeoutMs ?? DEFAULT_SESSION_TIMEOUT_MS,
      encoding: "utf8",
      windowsHide: true,
    });
    return ok({ kind: "reported" });
  } catch (error: unknown) {
    const failure = extractExecFailure(error, bin);
    if (failure.kind === "exit_error" && UNSUPPORTED_SUBCOMMAND_RE.test(failure.stderr)) {
      return ok({ kind: "unsupported", detail: failure.stderr });
    }
    return err(failure);
  }
}

/**
 * Executes a structured command under a Kache target lease:
 * `kache targets lease --path <cwd> [--label <label>] -- <argv...>`.
 */
export async function runLeasedExec(
  request: LeasedExecRequest,
): Promise<Result<LeasedExecResult, KacheCliError>> {
  const bin = resolveKacheBin(request.kacheBin);
  const args: string[] = ["targets", "lease", "--path", request.cwd];
  if (request.label !== undefined) {
    args.push("--label", request.label);
  }
  args.push("--", ...request.argv);

  return new Promise<Result<LeasedExecResult, KacheCliError>>((resolvePromise) => {
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let stdoutTruncated = false;
    let stderrTruncated = false;

    const useProcessGroup = process.platform !== "win32";
    const child = spawn(bin, args, {
      cwd: request.cwd,
      stdio: ["ignore", "pipe", "pipe"],
      shell: false,
      detached: useProcessGroup,
      windowsHide: true,
    });

    const signalTree = (sig: NodeJS.Signals) => {
      if (useProcessGroup && child.pid !== undefined) {
        try {
          process.kill(-child.pid, sig);
          return;
        } catch {
          // Fall back to signaling the direct child if process group already exited.
        }
      }
      child.kill(sig);
    };

    const terminateChild = () => {
      if (child.exitCode !== null || child.signalCode !== null) return;
      signalTree("SIGTERM");
      killTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          signalTree("SIGKILL");
        }
      }, KILL_GRACE_MS);
    };

    const onAbort = () => {
      aborted = true;
      terminateChild();
    };

    if (request.signal) {
      if (request.signal.aborted) {
        onAbort();
      } else {
        request.signal.addEventListener("abort", onAbort, { once: true });
      }
    }

    const timeoutMs = request.timeoutMs ?? DEFAULT_LEASE_TIMEOUT_MS;
    if (timeoutMs > 0) {
      timeoutTimer = setTimeout(() => {
        timedOut = true;
        terminateChild();
      }, timeoutMs);
    }

    const cleanup = () => {
      if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
      if (killTimer !== undefined) clearTimeout(killTimer);
      request.signal?.removeEventListener("abort", onAbort);
    };

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutBytes >= MAX_CAPTURE_BYTES) {
        stdoutTruncated = true;
        return;
      }
      const remaining = MAX_CAPTURE_BYTES - stdoutBytes;
      if (chunk.length > remaining) {
        stdoutChunks.push(chunk.subarray(0, remaining));
        stdoutBytes += remaining;
        stdoutTruncated = true;
      } else {
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.length;
      }
    });

    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrBytes >= MAX_CAPTURE_BYTES) {
        stderrTruncated = true;
        return;
      }
      const remaining = MAX_CAPTURE_BYTES - stderrBytes;
      if (chunk.length > remaining) {
        stderrChunks.push(chunk.subarray(0, remaining));
        stderrBytes += remaining;
        stderrTruncated = true;
      } else {
        stderrChunks.push(chunk);
        stderrBytes += chunk.length;
      }
    });

    child.on("error", (error: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (error.code === "ENOENT") {
        resolvePromise(err({ kind: "binary_missing", bin }));
      } else {
        resolvePromise(err({ kind: "spawn_error", message: error.message }));
      }
    });

    child.on("close", (exitCode, signal) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(
        ok({
          cwd: request.cwd,
          argv: request.argv,
          exitCode,
          signal,
          timedOut,
          aborted,
          stdout: Buffer.concat(stdoutChunks).toString("utf8"),
          stderr: Buffer.concat(stderrChunks).toString("utf8"),
          stdoutTruncated,
          stderrTruncated,
        }),
      );
    });
  });
}

function normalizePath(value: string): string {
  return value.length > 1 && value.endsWith("/") ? value.slice(0, -1) : value;
}

/** Finds the consumer and backing matching `checkoutPath` (exact or deepest ancestor match). */
export function matchCheckoutTarget(
  report: TargetsStatusReport,
  checkoutPath: string,
): TargetStatusMatch {
  const target = normalizePath(checkoutPath);
  let bestConsumer: ConsumerRecord | null = null;
  let bestLen = -1;

  for (const consumer of report.consumers) {
    const candidate = normalizePath(consumer.path);
    const isExact = target === candidate;
    const isChild = target.startsWith(`${candidate}/`);
    if ((isExact || isChild) && candidate.length > bestLen) {
      bestConsumer = consumer;
      bestLen = candidate.length;
    }
  }

  const backing =
    bestConsumer !== null
      ? (report.backings.find((item) => item.namespace === bestConsumer.namespace) ?? null)
      : null;

  return {
    checkoutPath: target,
    consumer: bestConsumer,
    backing,
    report,
  };
}

/** Runs read-only `kache targets status --json` and resolves the checkout -> backing view. */
export async function readTargetsStatus(opts: {
  readonly kacheBin?: string;
  readonly cwd: string;
  readonly checkoutPath?: string;
  readonly timeoutMs?: number;
}): Promise<Result<TargetStatusMatch, KacheCliError>> {
  const bin = resolveKacheBin(opts.kacheBin);
  try {
    const { stdout } = await execFileAsync(bin, ["targets", "status", "--json"], {
      cwd: opts.cwd,
      timeout: opts.timeoutMs ?? DEFAULT_CLI_TIMEOUT_MS,
      encoding: "utf8",
      maxBuffer: MAX_JSON_BUFFER_BYTES,
      windowsHide: true,
    });
    const parsed = parseTargetsStatusJson(stdout);
    if (!parsed.ok) {
      return err({ kind: "parse_error", parseError: parsed.error });
    }
    return ok(matchCheckoutTarget(parsed.value, opts.checkoutPath ?? opts.cwd));
  } catch (error: unknown) {
    return err(extractExecFailure(error, bin));
  }
}

/** Runs read-only `kache reclaim --dry-run --json` (gracefully reports `unsupported` on older binaries). */
export async function readReclaimPreview(opts: {
  readonly kacheBin?: string;
  readonly cwd: string;
  readonly timeoutMs?: number;
}): Promise<Result<ReclaimPreviewOutcome, KacheCliError>> {
  const bin = resolveKacheBin(opts.kacheBin);
  try {
    const { stdout } = await execFileAsync(bin, ["reclaim", "--dry-run", "--json"], {
      cwd: opts.cwd,
      timeout: opts.timeoutMs ?? DEFAULT_CLI_TIMEOUT_MS,
      encoding: "utf8",
      maxBuffer: MAX_JSON_BUFFER_BYTES,
      windowsHide: true,
    });
    const parsed = parseReclaimPreviewJson(stdout);
    if (!parsed.ok) {
      return err({ kind: "parse_error", parseError: parsed.error });
    }
    return ok({ kind: "available", report: parsed.value });
  } catch (error: unknown) {
    const failure = extractExecFailure(error, bin);
    if (failure.kind === "exit_error" && UNSUPPORTED_SUBCOMMAND_RE.test(failure.stderr)) {
      return ok({ kind: "unsupported", detail: failure.stderr });
    }
    return err(failure);
  }
}
