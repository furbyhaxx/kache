import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  parseLeasedExecInput,
  parseReclaimPreviewJson,
  parseTargetStatusInput,
  parseTargetsStatusJson,
  sampleHeadroomBytes,
} from "./contract.ts";
import { formatTargetStatus } from "./format.ts";
import { matchCheckoutTarget } from "./kache-cli.ts";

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

  test("parses coordinator reclaim dry-run fixture matching Rust Report", () => {
    const raw = readFileSync(join(FIXTURES_DIR, "reclaim-dry-run.json"), "utf8");
    const parsed = parseReclaimPreviewJson(raw);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.outcome).toBe("preview");
    expect(parsed.value.before?.volume).toBe("/mnt/cache");
    expect(parsed.value.before?.limitingQuota).toBe("0/258 (@build)");
    expect(parsed.value.before?.limitBytes).toBe(429496729600);
    expect(parsed.value.before?.quotaUsedBytes).toBe(322122547200);
    expect(parsed.value.before?.filesystemFreeBytes).toBe(161061273600);
    expect(parsed.value.goal).toEqual({
      quotaFreeBytes: 214748364800,
      filesystemFreeBytes: 68719476736,
    });
    expect(parsed.value.remainingBytes).toBe(107374182400);
    expect(parsed.value.estimatedTargetBytes).toBe(64424509440);
    expect(parsed.value.cacheBytesEvicted).toBe(0);
    expect(parsed.value.targets).toHaveLength(3);
    expect(parsed.value.targets[1]?.generationAgeSecs).toBe(14400);
    expect(parsed.value.targets[1]?.blocked).toBe("generation age 4h0m < 6h0m");
    expect(parsed.value.notes).toEqual(["preview includes only this user's target inventory"]);
  });

  test("parses local-only fallback reclaim preview with null sample and goal", () => {
    const raw = readFileSync(join(FIXTURES_DIR, "reclaim-dry-run-local-fallback.json"), "utf8");
    const parsed = parseReclaimPreviewJson(raw);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.outcome).toBe("preview");
    expect(parsed.value.goal).toBeNull();
    expect(parsed.value.before).toBeNull();
    expect(parsed.value.after).toBeNull();
    expect(parsed.value.remainingBytes).toBeNull();
    expect(parsed.value.estimatedTargetBytes).toBeNull();
    expect(parsed.value.cacheBytesEvicted).toBeNull();
    expect(parsed.value.targets).toHaveLength(1);
    expect(parsed.value.notes[0]).toContain("headroom unverified");
  });

  const decisionRows: ReadonlyArray<{
    readonly name: string;
    readonly json: string;
    readonly ok: boolean;
  }> = [
    {
      name: "rejects unknown outcome",
      json: JSON.stringify({
        outcome: "failed",
        goal: null,
        before: null,
        after: null,
        targets: [],
        notes: [],
      }),
      ok: false,
    },
    {
      name: "rejects legacy speculative wrapper without real fields",
      json: JSON.stringify({ report: { outcome: "partial", limiting_volume: "@build" } }),
      ok: false,
    },
    {
      name: "rejects missing targets array",
      json: JSON.stringify({
        outcome: "healthy",
        goal: null,
        before: null,
        after: null,
        notes: [],
      }),
      ok: false,
    },
    {
      name: "rejects target missing generation_age_secs",
      json: JSON.stringify({
        outcome: "preview",
        goal: null,
        before: null,
        after: null,
        targets: [
          {
            token: "t",
            path: "/x",
            estimated_bytes: 1,
            last_use_secs: 1,
            orphaned: false,
            blocked: null,
          },
        ],
        notes: [],
      }),
      ok: false,
    },
    {
      name: "accepts healthy report with null limiting_quota (unquota'd fs)",
      json: JSON.stringify({
        outcome: "healthy",
        goal: { quota_free_bytes: 0, filesystem_free_bytes: 68719476736 },
        before: {
          volume: "/mnt/cache",
          limiting_quota: null,
          limit_bytes: 500000000000,
          quota_used_bytes: 100000000000,
          filesystem_free_bytes: 400000000000,
          filesystem_capacity_bytes: 500000000000,
        },
        after: {
          volume: "/mnt/cache",
          limiting_quota: null,
          limit_bytes: 500000000000,
          quota_used_bytes: 100000000000,
          filesystem_free_bytes: 400000000000,
          filesystem_capacity_bytes: 500000000000,
        },
        measured_headroom_change: 0,
        remaining_bytes: 0,
        estimated_target_bytes: 0,
        reclaimed_targets: [],
        targets: [],
        cache_bytes_evicted: 0,
        notes: [],
      }),
      ok: true,
    },
  ];

  for (const row of decisionRows) {
    test(`reclaim parser decision row: ${row.name}`, () => {
      expect(parseReclaimPreviewJson(row.json).ok).toBe(row.ok);
    });
  }

  test("sampleHeadroomBytes picks smaller of quota headroom and filesystem free bytes", () => {
    expect(
      sampleHeadroomBytes({
        volume: "/mnt/cache",
        limitingQuota: "0/258 (@build)",
        limitBytes: 400,
        quotaUsedBytes: 300,
        filesystemFreeBytes: 150,
        filesystemCapacityBytes: 900,
      }),
    ).toBe(100);
    expect(
      sampleHeadroomBytes({
        volume: "/mnt/cache",
        limitingQuota: "0/258 (@build)",
        limitBytes: 400,
        quotaUsedBytes: 200,
        filesystemFreeBytes: 50,
        filesystemCapacityBytes: 900,
      }),
    ).toBe(50);
  });

  test("formatTargetStatus displays matched backing admission, generation age, and missing scopes", () => {
    const statusRaw = readFileSync(join(FIXTURES_DIR, "targets-status.json"), "utf8");
    const reclaimRaw = readFileSync(join(FIXTURES_DIR, "reclaim-dry-run.json"), "utf8");
    const fallbackRaw = readFileSync(
      join(FIXTURES_DIR, "reclaim-dry-run-local-fallback.json"),
      "utf8",
    );
    const status = parseTargetsStatusJson(statusRaw);
    const reclaim = parseReclaimPreviewJson(reclaimRaw);
    const fallback = parseReclaimPreviewJson(fallbackRaw);
    expect(status.ok && reclaim.ok && fallback.ok).toBe(true);
    if (!status.ok || !reclaim.ok || !fallback.ok) return;

    const match = matchCheckoutTarget(status.value, "/tmp/demo-repo/.worktrees/feat-worker");
    const fullText = formatTargetStatus(
      match,
      { kind: "available", report: reclaim.value },
      1796116250,
    );
    expect(fullText).toContain(
      "Generation: age=4h0m, last_use=2m0s ago, est=10.00 GiB, orphaned=false",
    );
    expect(fullText).toContain("Admission:  blocked — generation age 4h0m < 6h0m");
    expect(fullText).toContain("Reclaim preview: outcome=preview on /mnt/cache (0/258 (@build))");
    expect(fullText).toContain("notes / missing scopes:");
    expect(fullText).toContain("preview includes only this user's target inventory");

    const fallbackText = formatTargetStatus(
      match,
      { kind: "available", report: fallback.value },
      1796116250,
    );
    expect(fallbackText).toContain("local-only fallback; headroom/goal unavailable");
    expect(fallbackText).toContain("Admission:  blocked — generation age 4h0m < 6h0m");
    expect(fallbackText).toContain("headroom unverified");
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
