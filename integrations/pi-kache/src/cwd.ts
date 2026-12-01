/**
 * Working directory and Git checkout root resolution.
 * Resolves actual paths only; never invents a Kache backing path from a branch name.
 */

import { execFile } from "node:child_process";
import { realpathSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { promisify } from "node:util";
import { err, ok, type Result } from "./contract.ts";

const execFileAsync = promisify(execFile);

export type CwdError =
  | { readonly kind: "not_found"; readonly path: string }
  | { readonly kind: "not_directory"; readonly path: string };

/** Resolves and canonicalizes a requested working directory against a session base directory. */
export function resolveWorkingDirectory(
  requestedCwd: string | undefined,
  baseCwd: string,
): Result<string, CwdError> {
  const candidate =
    requestedCwd === undefined
      ? baseCwd
      : isAbsolute(requestedCwd)
        ? requestedCwd
        : resolve(baseCwd, requestedCwd);

  let canonical: string;
  try {
    canonical = realpathSync(candidate);
  } catch {
    return err({ kind: "not_found", path: candidate });
  }

  try {
    if (!statSync(canonical).isDirectory()) {
      return err({ kind: "not_directory", path: canonical });
    }
  } catch {
    return err({ kind: "not_found", path: canonical });
  }

  return ok(canonical);
}

/**
 * Resolves the actual Git checkout or worktree root containing `dir`, or returns `dir`
 * unchanged if outside a Git repository. Never shells out through `/bin/sh`.
 */
export async function resolveCheckoutRoot(dir: string, timeoutMs = 2_000): Promise<string> {
  try {
    const { stdout } = await execFileAsync("git", ["rev-parse", "--show-toplevel"], {
      cwd: dir,
      timeout: timeoutMs,
      encoding: "utf8",
      windowsHide: true,
    });
    const toplevel = stdout.trim();
    if (toplevel.length === 0) return dir;
    try {
      return realpathSync(toplevel);
    } catch {
      return toplevel;
    }
  } catch {
    return dir;
  }
}
