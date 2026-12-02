/**
 * Shared harness adapter for omp, Pi (pi-bolt), and PiG.
 *
 * State is strictly per-registration (inside `registerKacheAdapter`) because omp
 * invokes the extension entry point once per session, including subagents, in one process.
 */

import { parseLeasedExecInput, parseTargetStatusInput } from "./contract.ts";
import { resolveCheckoutRoot, resolveWorkingDirectory } from "./cwd.ts";
import { formatLeasedExecResult, formatTargetStatus } from "./format.ts";
import { identifySessionFromContext, resolveHostHarnessPid } from "./identity.ts";
import {
  type KacheCliError,
  type ReclaimPreviewOutcome,
  readReclaimPreview,
  readTargetsStatus,
  reportSession,
  runLeasedExec,
} from "./kache-cli.ts";

export interface HarnessUi {
  readonly notify?: (message: string, level?: "info" | "warning" | "error") => void;
}

export interface HarnessContext {
  readonly cwd?: string;
  readonly sessionManager?: unknown;
  readonly ui?: HarnessUi;
}

export interface HarnessToolResult {
  readonly content: readonly { readonly type: "text"; readonly text: string }[];
  readonly details: Readonly<Record<string, unknown>>;
  readonly isError?: boolean;
}

export interface HarnessToolDefinition {
  readonly name: string;
  readonly label: string;
  readonly description: string;
  readonly parameters: Readonly<Record<string, unknown>>;
  readonly execute: (
    toolCallId: string,
    params: unknown,
    signal?: AbortSignal,
    onUpdate?: unknown,
    ctx?: HarnessContext,
  ) => Promise<HarnessToolResult>;
}

export interface HarnessCommandDefinition {
  readonly description: string;
  readonly handler: (args: string, ctx?: HarnessContext) => Promise<void> | void;
}

export interface HarnessApi {
  readonly on: (event: string, handler: (event: unknown, ctx?: HarnessContext) => unknown) => void;
  readonly registerTool: (definition: HarnessToolDefinition) => void;
  readonly registerCommand?: (name: string, definition: HarnessCommandDefinition) => void;
}

export interface AdapterOptions {
  readonly kacheBin?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly resolvePid?: () => number | undefined;
  readonly registerSessionSwitch?: boolean;
}

interface ActiveSessionMapping {
  readonly sessionId: string;
  readonly parentId?: string;
  readonly checkout: string;
  readonly pid?: number;
}

function formatCliError(error: KacheCliError): string {
  switch (error.kind) {
    case "binary_missing":
      return `kache binary not found (${error.bin})`;
    case "exit_error":
      return `kache exited with code ${error.code ?? "unknown"}: ${error.stderr || "no stderr"}`;
    case "spawn_error":
      return `failed to spawn kache: ${error.message}`;
    case "parse_error":
      return `invalid JSON from kache (${error.parseError.kind}): ${error.parseError.message}`;
  }
}

/** Registers Kache session attribution, leased execution, and read-only status tools on a harness. */
export function registerKacheAdapter(pi: HarnessApi, options: AdapterOptions = {}): void {
  const env = options.env ?? process.env;
  const kacheBin = options.kacheBin ?? env["KACHE_BIN"];
  const resolvePid = options.resolvePid ?? resolveHostHarnessPid;

  let currentCwd = process.cwd();
  let activeMapping: ActiveSessionMapping | undefined;
  let lifecycleSeq = 0;

  async function endActiveMapping(mapping: ActiveSessionMapping): Promise<void> {
    await reportSession({
      ...(kacheBin !== undefined ? { kacheBin } : {}),
      cwd: mapping.checkout,
      sessionId: mapping.sessionId,
      ...(mapping.parentId !== undefined ? { parentId: mapping.parentId } : {}),
      ...(mapping.pid !== undefined ? { pid: mapping.pid } : {}),
      action: "end",
      timeoutMs: 1_500,
    });
  }

  async function syncSession(ctx: HarnessContext | undefined): Promise<void> {
    const seq = ++lifecycleSeq;
    const rawCwd = typeof ctx?.cwd === "string" && ctx.cwd.length > 0 ? ctx.cwd : process.cwd();
    const resolvedDir = resolveWorkingDirectory(undefined, rawCwd);
    const effectiveDir = resolvedDir.ok ? resolvedDir.value : rawCwd;
    currentCwd = effectiveDir;

    const identity = identifySessionFromContext(ctx, env);
    if (identity.kind === "off") {
      if (activeMapping) {
        const previous = activeMapping;
        activeMapping = undefined;
        await endActiveMapping(previous);
      }
      return;
    }

    const checkout = await resolveCheckoutRoot(effectiveDir);
    if (seq !== lifecycleSeq) return;

    const pid = resolvePid();
    const next: ActiveSessionMapping = {
      sessionId: identity.sessionId,
      ...(identity.parentId !== undefined ? { parentId: identity.parentId } : {}),
      checkout,
      ...(pid !== undefined ? { pid } : {}),
    };

    if (
      activeMapping &&
      activeMapping.sessionId === next.sessionId &&
      activeMapping.parentId === next.parentId &&
      activeMapping.checkout === next.checkout
    ) {
      return;
    }

    const previous = activeMapping;
    activeMapping = next;

    if (previous) {
      await endActiveMapping(previous);
    }

    await reportSession({
      ...(kacheBin !== undefined ? { kacheBin } : {}),
      cwd: next.checkout,
      sessionId: next.sessionId,
      ...(next.parentId !== undefined ? { parentId: next.parentId } : {}),
      ...(next.pid !== undefined ? { pid: next.pid } : {}),
      action: "start",
      timeoutMs: 1_500,
    });
  }

  pi.on("session_start", (_event, ctx) => {
    void syncSession(ctx);
  });

  // Pi (pi-bolt, pi-rs) and PiG removed `session_switch` and re-fire `session_start` on switch;
  // only omp still emits `session_switch` separately.
  const registerSessionSwitch =
    options.registerSessionSwitch ??
    ("registerFileWriteFallback" in pi && typeof pi.registerFileWriteFallback === "function");
  if (registerSessionSwitch) {
    try {
      pi.on("session_switch", (_event, ctx) => {
        void syncSession(ctx);
      });
    } catch {
      // Ignore if the harness rejects `session_switch`; `session_start` still runs.
    }
  }

  pi.on("session_shutdown", async () => {
    lifecycleSeq++;
    const previous = activeMapping;
    activeMapping = undefined;
    if (!previous) return;
    await endActiveMapping(previous);
  });

  pi.registerTool({
    name: "kache_leased_exec",
    label: "Kache leased exec",
    description:
      "Run a build or test command under a Kache target lease (`kache targets lease -- <argv>`) " +
      "for the command's exact lifetime. Takes structured `argv` (no shell interpolation) and " +
      "resolves `cwd` against the session's actual working directory.",
    parameters: {
      type: "object",
      properties: {
        argv: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          description: 'Executable and arguments, e.g. ["cargo", "test", "-p", "foo"]',
        },
        cwd: {
          type: "string",
          description:
            "Working directory (absolute or relative to session cwd). Defaults to session cwd.",
        },
        label: {
          type: "string",
          description: "Optional human-readable lease label shown in `kache targets status`.",
        },
        timeout_ms: {
          type: "number",
          description: "Optional timeout in milliseconds (default 300000).",
        },
      },
      required: ["argv"],
    },
    async execute(_toolCallId, params, signal, _onUpdate, ctx) {
      const parsed = parseLeasedExecInput(params);
      if (!parsed.ok) {
        return {
          content: [
            {
              type: "text",
              text: `Invalid parameters (${parsed.error.kind}): ${parsed.error.message}`,
            },
          ],
          details: { error: parsed.error },
          isError: true,
        };
      }

      const baseCwd = typeof ctx?.cwd === "string" && ctx.cwd.length > 0 ? ctx.cwd : currentCwd;
      const cwdResult = resolveWorkingDirectory(parsed.value.cwd, baseCwd);
      if (!cwdResult.ok) {
        return {
          content: [
            {
              type: "text",
              text: `Invalid cwd (${cwdResult.error.kind}): ${cwdResult.error.path}`,
            },
          ],
          details: { error: cwdResult.error },
          isError: true,
        };
      }

      const execResult = await runLeasedExec({
        ...(kacheBin !== undefined ? { kacheBin } : {}),
        cwd: cwdResult.value,
        argv: parsed.value.argv,
        ...(parsed.value.label !== undefined ? { label: parsed.value.label } : {}),
        ...(parsed.value.timeoutMs !== undefined ? { timeoutMs: parsed.value.timeoutMs } : {}),
        ...(signal instanceof AbortSignal ? { signal } : {}),
      });

      if (!execResult.ok) {
        return {
          content: [{ type: "text", text: formatCliError(execResult.error) }],
          details: { error: execResult.error },
          isError: true,
        };
      }

      const res = execResult.value;
      const failed = res.aborted || res.timedOut || res.exitCode !== 0;
      return {
        content: [{ type: "text", text: formatLeasedExecResult(res) }],
        details: {
          cwd: res.cwd,
          argv: res.argv,
          exitCode: res.exitCode,
          signal: res.signal,
          timedOut: res.timedOut,
          aborted: res.aborted,
        },
        ...(failed ? { isError: true } : {}),
      };
    },
  });

  async function queryStatusText(
    requestedCwd: string | undefined,
    includeReclaimPreview: boolean,
    ctx: HarnessContext | undefined,
  ): Promise<HarnessToolResult> {
    const baseCwd = typeof ctx?.cwd === "string" && ctx.cwd.length > 0 ? ctx.cwd : currentCwd;
    const cwdResult = resolveWorkingDirectory(requestedCwd, baseCwd);
    if (!cwdResult.ok) {
      return {
        content: [
          { type: "text", text: `Invalid cwd (${cwdResult.error.kind}): ${cwdResult.error.path}` },
        ],
        details: { error: cwdResult.error },
        isError: true,
      };
    }

    const checkoutPath = await resolveCheckoutRoot(cwdResult.value);
    const statusResult = await readTargetsStatus({
      ...(kacheBin !== undefined ? { kacheBin } : {}),
      cwd: cwdResult.value,
      checkoutPath,
    });
    if (!statusResult.ok) {
      return {
        content: [{ type: "text", text: formatCliError(statusResult.error) }],
        details: { error: statusResult.error },
        isError: true,
      };
    }

    let previewOutcome: ReclaimPreviewOutcome | undefined;
    if (includeReclaimPreview) {
      const previewResult = await readReclaimPreview({
        ...(kacheBin !== undefined ? { kacheBin } : {}),
        cwd: cwdResult.value,
      });
      if (previewResult.ok) {
        previewOutcome = previewResult.value;
      }
    }

    const text = formatTargetStatus(statusResult.value, previewOutcome);
    return {
      content: [{ type: "text", text }],
      details: {
        checkoutPath: statusResult.value.checkoutPath,
        backing: statusResult.value.backing,
        reclaimPreview: previewOutcome,
      },
    };
  }

  pi.registerTool({
    name: "kache_target_status",
    label: "Kache target status",
    description:
      "Read-only status and reclaim preview for the current checkout's Kache managed target " +
      "(checkout -> backing, active lease holders, age/eligibility, skip reason). Never mutates or deletes.",
    parameters: {
      type: "object",
      properties: {
        cwd: {
          type: "string",
          description: "Checkout or workspace directory to inspect. Defaults to session cwd.",
        },
        include_reclaim_preview: {
          type: "boolean",
          description: "Also run read-only `kache reclaim --dry-run --json` (default true).",
        },
      },
    },
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      const parsed = parseTargetStatusInput(params);
      if (!parsed.ok) {
        return {
          content: [
            {
              type: "text",
              text: `Invalid parameters (${parsed.error.kind}): ${parsed.error.message}`,
            },
          ],
          details: { error: parsed.error },
          isError: true,
        };
      }
      return queryStatusText(parsed.value.cwd, parsed.value.includeReclaimPreview, ctx);
    },
  });

  if (typeof pi.registerCommand === "function") {
    try {
      pi.registerCommand("kache-status", {
        description: "Show read-only Kache target backing, holders, age, and reclaim preview",
        async handler(args, ctx) {
          const requestedCwd =
            typeof args === "string" && args.trim().length > 0 ? args.trim() : undefined;
          const result = await queryStatusText(requestedCwd, true, ctx);
          const text = result.content[0]?.text ?? "No Kache status available.";
          if (typeof ctx?.ui?.notify === "function") {
            ctx.ui.notify(text, result.isError ? "warning" : "info");
          }
        },
      });
    } catch {
      // Ignore if harness rejects command registration in non-interactive mode.
    }
  }
}
