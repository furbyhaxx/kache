/**
 * Cross-harness session identity and host-process PID detection for omp, Pi (pi-bolt), and PiG.
 */

import { readFileSync } from "node:fs";
import { basename, dirname } from "node:path";

export type SessionIdentity =
  | {
      readonly kind: "active";
      readonly sessionId: string;
      readonly parentId?: string;
      readonly role: "root" | "child";
    }
  | {
      readonly kind: "off";
      readonly reason: string;
    };

export interface IdentifyInput {
  readonly file?: unknown;
  readonly dir?: unknown;
  readonly header?: unknown;
  readonly id?: unknown;
  readonly disabled?: boolean;
  readonly allowEphemeral?: boolean;
}

const UUID_SUFFIX_RE = /_([0-9a-f]{8}-[0-9a-f-]{27})$/i;
const UUID_SEGMENT_RE = /_([0-9a-f]{8}-[0-9a-f-]{27})(?=$|[^0-9a-f-])/gi;

function extractUuidFromPath(value: string): string | undefined {
  let found: string | undefined;
  for (const match of value.matchAll(UUID_SEGMENT_RE)) {
    if (match[1]) found = match[1];
  }
  return found;
}

function deriveChildSessionId(file: string, parentId: string): string {
  const stem = basename(file, ".jsonl").replace(/[^A-Za-z0-9._-]/g, "_");
  return stem.length > 0 ? `${parentId}:${stem}` : `${parentId}:child`;
}

/**
 * Identifies a root or child session across omp, Pi (pi-bolt), and PiG.
 *
 * - Preserves each session's own opaque `sessionId` and attaches `parentId` for subagents
 *   so many-to-many session mappings can end a child without clearing its parent.
 * - Disables attribution for `--no-session` runs (missing session file) unless `allowEphemeral`
 *   is explicitly enabled with a valid session ID.
 */
export function identifySession(input: IdentifyInput): SessionIdentity {
  if (input.disabled) {
    return { kind: "off", reason: "disabled by environment" };
  }

  const rawId =
    typeof input.id === "string" && input.id.trim().length > 0 ? input.id.trim() : undefined;
  const file = typeof input.file === "string" && input.file.length > 0 ? input.file : undefined;

  if (!file) {
    if (input.allowEphemeral && rawId) {
      return { kind: "active", sessionId: rawId, role: "root" };
    }
    return { kind: "off", reason: "ephemeral run without session file" };
  }

  const dir = typeof input.dir === "string" && input.dir.length > 0 ? input.dir : dirname(file);
  const parts = dir.split(/[/\\]/);

  // omp subagents under a --no-session parent live in /tmp/omp-task-<id>/.
  if (parts.some((part) => part.startsWith("omp-task-"))) {
    return { kind: "off", reason: "ephemeral omp-task directory" };
  }

  // omp subagent session files sit inside a directory named <timestamp>_<root-uuid>/.
  const ompParentId = parts.map((part) => part.match(UUID_SUFFIX_RE)?.[1]).find(Boolean);
  if (ompParentId) {
    const sessionId =
      rawId && rawId !== ompParentId ? rawId : deriveChildSessionId(file, ompParentId);
    return { kind: "active", sessionId, parentId: ompParentId, role: "child" };
  }

  // pi-bolt and PiG child sessions record `parentSession` in their session header.
  if (
    typeof input.header === "object" &&
    input.header !== null &&
    "parentSession" in input.header
  ) {
    const parentSession = (input.header as { readonly parentSession?: unknown }).parentSession;
    if (typeof parentSession === "string" && parentSession.length > 0) {
      const parentId = extractUuidFromPath(parentSession) ?? parentSession;
      const sessionId = rawId && rawId !== parentId ? rawId : deriveChildSessionId(file, parentId);
      return { kind: "active", sessionId, parentId, role: "child" };
    }
  }

  const sessionId = rawId ?? extractUuidFromPath(file);
  if (!sessionId) {
    return { kind: "off", reason: "missing session id" };
  }
  return { kind: "active", sessionId, role: "root" };
}

interface SessionManagerLike {
  readonly getSessionFile?: () => unknown;
  readonly getSessionId?: () => unknown;
  readonly getHeader?: () => unknown;
}

function asSessionManager(value: unknown): SessionManagerLike | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  return value as SessionManagerLike;
}

/** Extracts `SessionIdentity` safely from a harness event context. */
export function identifySessionFromContext(
  ctx: unknown,
  env: Readonly<Record<string, string | undefined>> = process.env,
): SessionIdentity {
  const disabled = env["KACHE_ADAPTER_OFF"] === "1";
  const allowEphemeral = env["KACHE_ADAPTER_ALLOW_EPHEMERAL"] === "1";
  try {
    if (typeof ctx !== "object" || ctx === null || !("sessionManager" in ctx)) {
      return identifySession({ disabled, allowEphemeral });
    }
    const manager = asSessionManager((ctx as { readonly sessionManager?: unknown }).sessionManager);
    const file =
      typeof manager?.getSessionFile === "function" ? manager.getSessionFile() : undefined;
    const id = typeof manager?.getSessionId === "function" ? manager.getSessionId() : undefined;
    const header = typeof manager?.getHeader === "function" ? manager.getHeader() : undefined;
    return identifySession({
      file,
      dir: typeof file === "string" ? dirname(file) : undefined,
      header,
      id,
      disabled,
      allowEphemeral,
    });
  } catch {
    return { kind: "off", reason: "sessionManager unavailable" };
  }
}

const KNOWN_HARNESS_COMMS = new Set(["omp", "pi-bolt", "pi", "pig"]);
const BRIDGE_RUNTIME_COMMS = new Set(["bun", "node", "nodejs"]);

function readProcComm(pid: number): string | undefined {
  if (!Number.isInteger(pid) || pid <= 1) return undefined;
  try {
    return readFileSync(`/proc/${pid}/comm`, "utf8").trim();
  } catch {
    return undefined;
  }
}

/**
 * Resolves the host harness process PID for crash-lifetime tracking (`--pid`).
 *
 * - If this process is the harness itself (`omp`, `pi-bolt`, `pi`, `pig`), returns `pid`.
 * - If this process is a JS bridge runtime (`bun`/`node`) whose direct parent is a known
 *   harness (`pig` extension bridge), returns `ppid` so crash tracking follows the harness.
 * - Otherwise returns `undefined` (omitting `--pid` rather than guessing an adapter-only PID).
 */
export function resolveHostHarnessPid(
  pid: number = process.pid,
  ppid: number = process.ppid,
  readComm: (targetPid: number) => string | undefined = readProcComm,
): number | undefined {
  const selfComm = readComm(pid);
  if (selfComm && KNOWN_HARNESS_COMMS.has(selfComm)) {
    return pid;
  }
  if (selfComm && BRIDGE_RUNTIME_COMMS.has(selfComm)) {
    const parentComm = readComm(ppid);
    if (parentComm && KNOWN_HARNESS_COMMS.has(parentComm)) {
      return ppid;
    }
    // omp/pi-bolt running directly under bun/node without a separate harness parent
    // still have the current process as the harness process when parent is a shell or init.
    return undefined;
  }
  return undefined;
}
