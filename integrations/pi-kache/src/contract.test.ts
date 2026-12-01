import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  parseLeasedExecInput,
  parseReclaimPreviewJson,
  parseTargetStatusInput,
  parseTargetsStatusJson,
} from "./contract.ts";

const FIXTURES_DIR = join(import.meta.dir, "..", "fixtures");

describe("contract parsers", () => {
  test("parses real targets-status fixture", () => {
    const raw = readFileSync(join(FIXTURES_DIR, "targets-status.json"), "utf8");
    const parsed = parseTargetsStatusJson(raw);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.consumers).toHaveLength(3);
    expect(parsed.value.backings).toHaveLength(3);
    expect(parsed.value.backings[0]?.activeLeases[0]).toEqual({
      pid: 12345,
      what: "cargo-test",
      since: 1796116200,
    });
  });

  test("parses reclaim dry-run fixture", () => {
    const raw = readFileSync(join(FIXTURES_DIR, "reclaim-dry-run.json"), "utf8");
    const parsed = parseReclaimPreviewJson(raw);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.outcome).toBe("partial");
    expect(parsed.value.limitingVolume).toBe("@build");
    expect(parsed.value.cacheBytesEvicted).toBe(0);
    expect(parsed.value.skipped).toHaveLength(2);
  });

  test("rejects malformed JSON and invalid leased exec arguments", () => {
    expect(parseTargetsStatusJson("{not json").ok).toBe(false);
    expect(parseLeasedExecInput({ argv: [] }).ok).toBe(false);
    expect(parseLeasedExecInput({ argv: "cargo test" }).ok).toBe(false);
    expect(parseLeasedExecInput({ argv: ["cargo", 123] }).ok).toBe(false);
    expect(parseLeasedExecInput({ argv: ["cargo"], timeout_ms: 0 }).ok).toBe(false);
    expect(parseTargetStatusInput({ include_reclaim_preview: "yes" }).ok).toBe(false);
  });

  test("accepts valid structured leased exec input", () => {
    const parsed = parseLeasedExecInput({
      argv: ["cargo", "test", "-p", "kache-core"],
      cwd: ".worktrees/feat-a",
      label: "unit-tests",
      timeout_ms: 30_000,
    });
    expect(parsed).toEqual({
      ok: true,
      value: {
        argv: ["cargo", "test", "-p", "kache-core"],
        cwd: ".worktrees/feat-a",
        label: "unit-tests",
        timeoutMs: 30_000,
      },
    });
  });
});
