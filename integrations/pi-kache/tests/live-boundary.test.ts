import { afterEach, describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { readReclaimPreview, readTargetsStatus, runLeasedExec } from "../src/kache-cli.ts";

const PACKAGE_ROOT = resolve(import.meta.dir, "..");
const ADAPTER_ENTRY = join(PACKAGE_ROOT, "src", "index.ts");
const REPO_ROOT = resolve(PACKAGE_ROOT, "..", "..");
const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function commandExists(name: string): boolean {
  return Bun.which(name) !== null;
}

function makeRecorderKache(dir: string, logPath: string): string {
  const binPath = join(dir, "fake-kache");
  const script = `#!/usr/bin/env bun
import { appendFileSync } from "node:fs";
appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ cwd: process.cwd(), args: process.argv.slice(2) }) + "\\n");
process.exit(0);
`;
  writeFileSync(binPath, script, "utf8");
  chmodSync(binPath, 0o755);
  return binPath;
}

function readLog(logPath: string): Array<{ cwd: string; args: string[] }> {
  try {
    return readFileSync(logPath, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => JSON.parse(line) as { cwd: string; args: string[] });
  } catch {
    return [];
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("live kache CLI boundary", () => {
  test.if(commandExists("kache"))(
    "reads real targets status and holds/releases a real kache lease for command lifetime",
    async () => {
      const status = await readTargetsStatus({
        cwd: REPO_ROOT,
        checkoutPath: REPO_ROOT,
      });
      expect(status.ok).toBe(true);
      if (!status.ok) return;
      expect(status.value.report.dryRun).toBe(true);

      const preview = await readReclaimPreview({ cwd: REPO_ROOT });
      expect(preview.ok).toBe(true);

      // Only run real lease test when this worktree is registered as a managed consumer.
      if (!status.value.backing) return;

      const label = `adapter-live-test-${process.pid}`;
      const namespace = status.value.backing.namespace;
      const leaseCheck = await runLeasedExec({
        cwd: REPO_ROOT,
        label,
        argv: [
          "bun",
          "-e",
          `const out = Bun.spawnSync(["kache", "targets", "status", "--json"]);
           const data = JSON.parse(out.stdout.toString());
           const b = data.report.backings.find((x) => x.namespace === ${JSON.stringify(namespace)});
           const found = b?.active_leases?.some((l) => l.what === ${JSON.stringify(label)}) ?? false;
           console.log(found ? "LEASE_VISIBLE" : "LEASE_MISSING");`,
        ],
      });
      expect(leaseCheck.ok).toBe(true);
      if (!leaseCheck.ok) return;
      expect(leaseCheck.value.exitCode).toBe(0);
      expect(leaseCheck.value.stdout.trim()).toBe("LEASE_VISIBLE");

      // After command exit, the lease must be released.
      const afterStatus = await readTargetsStatus({
        cwd: REPO_ROOT,
        checkoutPath: REPO_ROOT,
      });
      expect(afterStatus.ok).toBe(true);
      if (!afterStatus.ok) return;
      const stillHeld =
        afterStatus.value.backing?.activeLeases.some((l) => l.what === label) ?? false;
      expect(stillHeld).toBe(false);
    },
    15_000,
  );
});

describe("live installed harnesses (isolated)", () => {
  for (const harness of ["omp", "pi-bolt", "pig"] as const) {
    test.if(commandExists(harness))(
      `${harness}: registers /kache-status, resolves worktree root from subdir, reports start+end, skips --no-session`,
      async () => {
        const tmp = makeTempDir(`kache-${harness}-`);
        const sessDir = join(tmp, "sessions");
        mkdirSync(sessDir);
        const logPath = join(tmp, "calls.jsonl");
        const fakeKache = makeRecorderKache(tmp, logPath);

        // Run from a subdirectory (integrations/pi-kache) to verify checkout root resolution.
        const child = spawn(
          harness,
          ["--mode", "rpc", "--no-extensions", "--session-dir", sessDir, "-e", ADAPTER_ENTRY],
          {
            cwd: PACKAGE_ROOT,
            env: { ...process.env, KACHE_BIN: fakeKache },
            stdio: ["pipe", "pipe", "ignore"],
          },
        );

        let stdout = "";
        child.stdout.on("data", (chunk: Buffer) => {
          stdout += chunk.toString("utf8");
        });

        child.stdin.write(`${JSON.stringify({ type: "get_commands", id: "1" })}\n`);
        await Bun.sleep(1_500);
        child.stdin.end();

        await new Promise<void>((resolveExit) => {
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            resolveExit();
          }, 8_000);
          child.on("close", () => {
            clearTimeout(timer);
            resolveExit();
          });
        });

        expect(stdout).toContain('"name":"kache-status"');

        const calls = readLog(logPath);
        expect(calls.length).toBeGreaterThanOrEqual(2);
        const startCall = calls[0];
        const endCall = calls.at(-1);
        expect(startCall?.cwd).toBe(REPO_ROOT);
        expect(startCall?.args[0]).toBe("reclaim-session");
        expect(startCall?.args).toContain("--session");
        expect(startCall?.args).not.toContain("--end");
        expect(endCall?.cwd).toBe(REPO_ROOT);
        expect(endCall?.args).toContain("--end");

        // Verify --no-session skips session attribution.
        const ephemeralLog = join(tmp, "ephemeral.jsonl");
        const fakeEphemeral = makeRecorderKache(tmp, ephemeralLog);
        const ephChild = spawn(
          harness,
          ["--mode", "rpc", "--no-extensions", "--no-session", "-e", ADAPTER_ENTRY],
          {
            cwd: PACKAGE_ROOT,
            env: { ...process.env, KACHE_BIN: fakeEphemeral },
            stdio: ["pipe", "pipe", "ignore"],
          },
        );
        ephChild.stdin.write(`${JSON.stringify({ type: "get_commands", id: "2" })}\n`);
        await Bun.sleep(1_000);
        ephChild.stdin.end();
        await new Promise<void>((resolveExit) => {
          const timer = setTimeout(() => {
            ephChild.kill("SIGKILL");
            resolveExit();
          }, 5_000);
          ephChild.on("close", () => {
            clearTimeout(timer);
            resolveExit();
          });
        });
        expect(readLog(ephemeralLog)).toHaveLength(0);
      },
      20_000,
    );
  }
});
