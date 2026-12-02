import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type HarnessApi,
  type HarnessCommandDefinition,
  type HarnessContext,
  type HarnessToolDefinition,
  registerKacheAdapter,
} from "./adapter.ts";

const FIXTURES_DIR = join(import.meta.dir, "..", "fixtures");
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "kache-adapter-harness-"));
  tempDirs.push(dir);
  return dir;
}

class FakeHarness implements HarnessApi {
  readonly handlers = new Map<string, Array<(event: unknown, ctx?: HarnessContext) => unknown>>();
  readonly tools = new Map<string, HarnessToolDefinition>();
  readonly commands = new Map<string, HarnessCommandDefinition>();

  on(event: string, handler: (event: unknown, ctx?: HarnessContext) => unknown): void {
    const list = this.handlers.get(event) ?? [];
    list.push(handler);
    this.handlers.set(event, list);
  }

  registerTool(definition: HarnessToolDefinition): void {
    this.tools.set(definition.name, definition);
  }

  registerCommand(name: string, definition: HarnessCommandDefinition): void {
    this.commands.set(name, definition);
  }

  async emit(event: string, payload: unknown, ctx?: HarnessContext): Promise<void> {
    const list = this.handlers.get(event) ?? [];
    for (const handler of list) {
      await handler(payload, ctx);
    }
  }
}

function makeFakeKache(dir: string, logPath: string): string {
  const binPath = join(dir, "fake-kache");
  const statusFixture = join(FIXTURES_DIR, "targets-status.json");
  const reclaimFixture = join(FIXTURES_DIR, "reclaim-dry-run.json");
  const script = `#!/usr/bin/env bun
import { appendFileSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ cwd: process.cwd(), args }) + "\\n");

if (args[0] === "reclaim-session") process.exit(0);
if (args[0] === "targets" && args[1] === "status") {
  process.stdout.write(readFileSync(${JSON.stringify(statusFixture)}, "utf8"));
  process.exit(0);
}
if (args[0] === "reclaim" && args.includes("--dry-run")) {
  process.stdout.write(readFileSync(${JSON.stringify(reclaimFixture)}, "utf8"));
  process.exit(0);
}
if (args[0] === "targets" && args[1] === "lease") {
  const sep = args.indexOf("--");
  const cmd = args.slice(sep + 1);
  const res = spawnSync(cmd[0], cmd.slice(1), { stdio: "inherit", shell: false });
  process.exit(res.status ?? 1);
}
process.exit(1);
`;
  writeFileSync(binPath, script, "utf8");
  chmodSync(binPath, 0o755);
  return binPath;
}

function readCalls(logPath: string): Array<{ cwd: string; args: string[] }> {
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

async function waitForCalls(logPath: string, minCount: number, timeoutMs = 2_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (readCalls(logPath).length >= minCount) return;
    await Bun.sleep(20);
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("registerKacheAdapter", () => {
  test("maintains isolated many-to-many session mappings across concurrent sessions", async () => {
    const dir = makeTempDir();
    const repoA = join(dir, "repo-a");
    mkdirSync(repoA);
    const logPath = join(dir, "calls.jsonl");
    const fakeBin = makeFakeKache(dir, logPath);

    const harnessA = new FakeHarness();
    const harnessB = new FakeHarness();
    registerKacheAdapter(harnessA, { kacheBin: fakeBin, resolvePid: () => 1001 });
    registerKacheAdapter(harnessB, { kacheBin: fakeBin, resolvePid: () => 1002 });

    await harnessA.emit(
      "session_start",
      {},
      {
        cwd: repoA,
        sessionManager: {
          getSessionFile: () => "/tmp/s/2026-12-01_11111111-1111-1111-1111-111111111111.jsonl",
          getSessionId: () => "11111111-1111-1111-1111-111111111111",
        },
      },
    );
    await harnessB.emit(
      "session_start",
      {},
      {
        cwd: repoA,
        sessionManager: {
          getSessionFile: () =>
            "/tmp/s/2026-12-01_11111111-1111-1111-1111-111111111111/WorkerB.jsonl",
          getSessionId: () => "child-b",
        },
      },
    );
    await waitForCalls(logPath, 2);

    // Closing session A must only send --end for session A, leaving child-b untouched.
    await harnessA.emit("session_shutdown", {});
    await waitForCalls(logPath, 3);

    const calls = readCalls(logPath);
    const endCalls = calls.filter((c) => c.args.includes("--end"));
    expect(endCalls).toHaveLength(1);
    expect(endCalls[0]?.args).toContain("11111111-1111-1111-1111-111111111111");
    expect(endCalls[0]?.args).not.toContain("child-b");
  });

  test("switches session checkout cleanly on subsequent session_start without registering session_switch on Pi harnesses", async () => {
    const dir = makeTempDir();
    const repoA = join(dir, "repo-a");
    const repoB = join(dir, "repo-b");
    mkdirSync(repoA);
    mkdirSync(repoB);
    const logPath = join(dir, "calls.jsonl");
    const fakeBin = makeFakeKache(dir, logPath);

    const harness = new FakeHarness();
    registerKacheAdapter(harness, { kacheBin: fakeBin, resolvePid: () => 2001 });

    expect(harness.handlers.has("session_switch")).toBe(false);

    await harness.emit(
      "session_start",
      { reason: "startup" },
      {
        cwd: repoA,
        sessionManager: {
          getSessionFile: () => "/tmp/s/2026-12-01_aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.jsonl",
          getSessionId: () => "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        },
      },
    );
    await waitForCalls(logPath, 1);

    await harness.emit(
      "session_start",
      { reason: "resume" },
      {
        cwd: repoB,
        sessionManager: {
          getSessionFile: () => "/tmp/s/2026-12-01_bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb.jsonl",
          getSessionId: () => "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        },
      },
    );
    await waitForCalls(logPath, 3);

    const calls = readCalls(logPath);
    expect(calls[0]?.cwd).toBe(repoA);
    expect(calls[1]?.cwd).toBe(repoA);
    expect(calls[1]?.args).toContain("--end");
    expect(calls[2]?.cwd).toBe(repoB);
    expect(calls[2]?.args).toContain("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
  });

  test("switches session checkout cleanly on session_switch for omp harnesses", async () => {
    const dir = makeTempDir();
    const repoA = join(dir, "repo-a");
    const repoB = join(dir, "repo-b");
    mkdirSync(repoA);
    mkdirSync(repoB);
    const logPath = join(dir, "calls.jsonl");
    const fakeBin = makeFakeKache(dir, logPath);

    const harness = new FakeHarness();
    Object.assign(harness, { registerFileWriteFallback: () => {} });
    registerKacheAdapter(harness, { kacheBin: fakeBin, resolvePid: () => 2001 });

    expect(harness.handlers.has("session_switch")).toBe(true);

    await harness.emit(
      "session_start",
      {},
      {
        cwd: repoA,
        sessionManager: {
          getSessionFile: () => "/tmp/s/2026-12-01_aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.jsonl",
          getSessionId: () => "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        },
      },
    );
    await waitForCalls(logPath, 1);

    await harness.emit(
      "session_switch",
      {},
      {
        cwd: repoB,
        sessionManager: {
          getSessionFile: () => "/tmp/s/2026-12-01_bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb.jsonl",
          getSessionId: () => "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        },
      },
    );
    await waitForCalls(logPath, 3);

    const calls = readCalls(logPath);
    expect(calls[0]?.cwd).toBe(repoA);
    expect(calls[1]?.cwd).toBe(repoA);
    expect(calls[1]?.args).toContain("--end");
    expect(calls[2]?.cwd).toBe(repoB);
    expect(calls[2]?.args).toContain("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
  });

  test("executes kache_leased_exec and kache_target_status tools and /kache-status command", async () => {
    const dir = makeTempDir();
    const workdir = join(dir, "work");
    mkdirSync(workdir);
    const logPath = join(dir, "calls.jsonl");
    const fakeBin = makeFakeKache(dir, logPath);

    const harness = new FakeHarness();
    registerKacheAdapter(harness, { kacheBin: fakeBin, resolvePid: () => undefined });

    const execTool = harness.tools.get("kache_leased_exec");
    expect(execTool).toBeDefined();
    const execResult = await execTool?.execute(
      "call-1",
      { argv: ["echo", "leased-ok"], label: "smoke" },
      undefined,
      undefined,
      { cwd: workdir },
    );
    expect(execResult?.isError).toBeUndefined();
    expect(execResult?.content[0]?.text).toContain("leased-ok");

    const statusTool = harness.tools.get("kache_target_status");
    expect(statusTool).toBeDefined();
    const statusResult = await statusTool?.execute(
      "call-2",
      { include_reclaim_preview: true },
      undefined,
      undefined,
      { cwd: workdir },
    );
    expect(statusResult?.isError).toBeUndefined();
    expect(statusResult?.content[0]?.text).toContain(
      "Reclaim preview: outcome=preview on /mnt/cache (0/258 (@build))",
    );
    expect(statusResult?.content[0]?.text).toContain("notes / missing scopes:");

    const notifications: string[] = [];
    const cmd = harness.commands.get("kache-status");
    expect(cmd).toBeDefined();
    await cmd?.handler("", {
      cwd: workdir,
      ui: { notify: (msg) => notifications.push(msg) },
    });
    expect(notifications).toHaveLength(1);
    expect(notifications[0]).toContain("Checkout:");

    // Verify zero destructive subcommands were ever invoked.
    const calls = readCalls(logPath);
    for (const call of calls) {
      expect(call.args).not.toContain("--yes");
      expect(call.args).not.toContain("--apply");
      expect(call.args[0]).not.toBe("clean");
      expect(call.args[0]).not.toBe("gc");
    }
  });
});
