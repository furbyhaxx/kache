import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseTargetsStatusJson } from "./contract.ts";
import {
  matchCheckoutTarget,
  readReclaimPreview,
  readTargetsStatus,
  reportSession,
  runLeasedExec,
} from "./kache-cli.ts";

const FIXTURES_DIR = join(import.meta.dir, "..", "fixtures");
const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "kache-adapter-cli-"));
  tempDirs.push(dir);
  return dir;
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function writeFakeKache(dir: string, logPath: string, opts?: { legacy?: boolean }): string {
  const binPath = join(dir, "fake-kache");
  const statusFixture = join(FIXTURES_DIR, "targets-status.json");
  const reclaimFixture = join(FIXTURES_DIR, "reclaim-dry-run.json");
  const legacy = opts?.legacy === true;

  const script = `#!/usr/bin/env bun
import { appendFileSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const args = process.argv.slice(2);
appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ cwd: process.cwd(), args }) + "\\n");

if (args[0] === "reclaim-session") {
  if (${JSON.stringify(legacy)}) {
    process.stderr.write("error: unrecognized subcommand 'reclaim-session'\\n");
    process.exit(2);
  }
  process.exit(0);
}

if (args[0] === "reclaim" && args.includes("--dry-run") && args.includes("--json")) {
  if (${JSON.stringify(legacy)}) {
    process.stderr.write("error: unrecognized subcommand 'reclaim'\\n");
    process.exit(2);
  }
  process.stdout.write(readFileSync(${JSON.stringify(reclaimFixture)}, "utf8"));
  process.exit(0);
}

if (args[0] === "targets" && args[1] === "status" && args.includes("--json")) {
  process.stdout.write(readFileSync(${JSON.stringify(statusFixture)}, "utf8"));
  process.exit(0);
}

if (args[0] === "targets" && args[1] === "lease") {
  const sep = args.indexOf("--");
  if (sep < 0 || sep + 1 >= args.length) {
    process.stderr.write("missing command after --\\n");
    process.exit(2);
  }
  const cmd = args.slice(sep + 1);
  const res = spawnSync(cmd[0], cmd.slice(1), { stdio: "inherit", shell: false });
  if (res.signal) {
    process.kill(process.pid, res.signal);
  }
  process.exit(res.status ?? 1);
}

process.stderr.write("unexpected args: " + JSON.stringify(args) + "\\n");
process.exit(1);
`;
  writeFileSync(binPath, script, "utf8");
  chmodSync(binPath, 0o755);
  return binPath;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("kache-cli boundary", () => {
  test("reports session start and end with cwd, parent, and pid", async () => {
    const dir = makeTempDir();
    const logPath = join(dir, "invocations.jsonl");
    const fakeBin = writeFakeKache(dir, logPath);

    const startRes = await reportSession({
      kacheBin: fakeBin,
      cwd: dir,
      sessionId: "sess-1",
      parentId: "root-0",
      pid: 4242,
      action: "start",
    });
    expect(startRes).toEqual({ ok: true, value: { kind: "reported" } });

    const endRes = await reportSession({
      kacheBin: fakeBin,
      cwd: dir,
      sessionId: "sess-1",
      parentId: "root-0",
      pid: 4242,
      action: "end",
    });
    expect(endRes).toEqual({ ok: true, value: { kind: "reported" } });

    const calls = readFileSync(logPath, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as { cwd: string; args: string[] });

    expect(calls).toEqual([
      {
        cwd: dir,
        args: ["reclaim-session", "--session", "sess-1", "--parent", "root-0", "--pid", "4242"],
      },
      {
        cwd: dir,
        args: [
          "reclaim-session",
          "--session",
          "sess-1",
          "--parent",
          "root-0",
          "--pid",
          "4242",
          "--end",
        ],
      },
    ]);
  });

  test("degrades gracefully to unsupported on older kache binaries", async () => {
    const dir = makeTempDir();
    const logPath = join(dir, "invocations.jsonl");
    const fakeBin = writeFakeKache(dir, logPath, { legacy: true });

    const sessionRes = await reportSession({
      kacheBin: fakeBin,
      cwd: dir,
      sessionId: "sess-1",
      action: "start",
    });
    expect(sessionRes.ok).toBe(true);
    if (sessionRes.ok) {
      expect(sessionRes.value.kind).toBe("unsupported");
    }

    const previewRes = await readReclaimPreview({ kacheBin: fakeBin, cwd: dir });
    expect(previewRes.ok).toBe(true);
    if (previewRes.ok) {
      expect(previewRes.value.kind).toBe("unsupported");
    }
  });

  test("runLeasedExec passes structured argv without shell interpolation", async () => {
    const dir = makeTempDir();
    const logPath = join(dir, "invocations.jsonl");
    const markerPath = join(dir, "should-not-exist");
    const fakeBin = writeFakeKache(dir, logPath);

    const maliciousArg = `$(touch ${markerPath}); echo literal`;
    const res = await runLeasedExec({
      kacheBin: fakeBin,
      cwd: dir,
      label: "unit-check",
      argv: ["printf", "%s", maliciousArg],
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.exitCode).toBe(0);
    expect(res.value.stdout).toBe(maliciousArg);
    expect(existsSync(markerPath)).toBe(false);

    const calls = readFileSync(logPath, "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as { cwd: string; args: string[] });
    expect(calls[0]).toEqual({
      cwd: dir,
      args: [
        "targets",
        "lease",
        "--path",
        dir,
        "--label",
        "unit-check",
        "--",
        "printf",
        "%s",
        maliciousArg,
      ],
    });
  });

  test("runLeasedExec terminates entire leased process group on AbortSignal without leaving orphan grandchild", async () => {
    const dir = makeTempDir();
    const logPath = join(dir, "invocations.jsonl");
    const pidFile = join(dir, "grandchild.pid");
    const fakeBin = writeFakeKache(dir, logPath);
    const controller = new AbortController();

    const pending = runLeasedExec({
      kacheBin: fakeBin,
      cwd: dir,
      argv: [
        "bun",
        "-e",
        `import { writeFileSync } from "node:fs";
         const child = Bun.spawn(["sleep", "30"]);
         writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
         await child.exited;`,
      ],
      signal: controller.signal,
    });

    // Wait until the grandchild sleep process has written its PID.
    const deadline = Date.now() + 2_000;
    while (!existsSync(pidFile) && Date.now() < deadline) {
      await Bun.sleep(20);
    }
    expect(existsSync(pidFile)).toBe(true);
    const grandchildPid = Number(readFileSync(pidFile, "utf8").trim());
    expect(Number.isInteger(grandchildPid) && grandchildPid > 1).toBe(true);

    controller.abort();
    const res = await pending;
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value.aborted).toBe(true);

    // Process-group termination must leave no orphaned grandchild running.
    await Bun.sleep(50);
    expect(isPidAlive(grandchildPid)).toBe(false);
  });

  test("matchCheckoutTarget prefers child worktree over parent checkout", () => {
    const raw = readFileSync(join(FIXTURES_DIR, "targets-status.json"), "utf8");
    const parsed = parseTargetsStatusJson(raw);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    const childMatch = matchCheckoutTarget(
      parsed.value,
      "/tmp/demo-repo/.worktrees/feat-worker/crates/foo",
    );
    expect(childMatch.consumer?.namespace).toBe("furbyhaxx/demo/feat/worker");
    expect(childMatch.backing?.backing).toBe("/mnt/cache/target/furbyhaxx/demo/feat/worker");

    const rootMatch = matchCheckoutTarget(parsed.value, "/tmp/demo-repo/src");
    expect(rootMatch.consumer?.namespace).toBe("furbyhaxx/demo/dev");
    expect(rootMatch.backing?.activeLeases).toHaveLength(1);
  });

  test("readTargetsStatus and readReclaimPreview parse real fixture shapes", async () => {
    const dir = makeTempDir();
    const logPath = join(dir, "invocations.jsonl");
    const fakeBin = writeFakeKache(dir, logPath);

    const status = await readTargetsStatus({
      kacheBin: fakeBin,
      cwd: dir,
      checkoutPath: "/tmp/demo-repo",
    });
    expect(status.ok).toBe(true);
    if (status.ok) {
      expect(status.value.backing?.namespace).toBe("furbyhaxx/demo/dev");
    }

    const preview = await readReclaimPreview({ kacheBin: fakeBin, cwd: dir });
    expect(preview.ok).toBe(true);
    if (preview.ok && preview.value.kind === "available") {
      expect(preview.value.report.before?.volume).toBe("/mnt/cache");
      expect(preview.value.report.before?.limitingQuota).toBe("0/258 (@build)");
      expect(preview.value.report.targets).toHaveLength(3);
    }
  });
});
