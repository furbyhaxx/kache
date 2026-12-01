/**
 * Human-readable formatting for Kache status/preview and leased execution outputs.
 */

import type { ReclaimPreviewReport } from "./contract.ts";
import type { LeasedExecResult, ReclaimPreviewOutcome, TargetStatusMatch } from "./kache-cli.ts";

function formatDuration(seconds: number): string {
  const abs = Math.max(0, Math.floor(seconds));
  const hours = Math.floor(abs / 3600);
  const mins = Math.floor((abs % 3600) / 60);
  const secs = abs % 60;
  if (hours > 0) return `${hours}h${mins}m`;
  if (mins > 0) return `${mins}m${secs}s`;
  return `${secs}s`;
}

function formatBytes(bytes: number): string {
  const gib = 1024 ** 3;
  const mib = 1024 ** 2;
  if (bytes >= gib) return `${(bytes / gib).toFixed(2)} GiB`;
  if (bytes >= mib) return `${(bytes / mib).toFixed(1)} MiB`;
  return `${bytes} B`;
}

/** Formats read-only target status and optional reclaim preview for display. */
export function formatTargetStatus(
  match: TargetStatusMatch,
  preview?: ReclaimPreviewOutcome,
  nowUnix: number = Math.floor(Date.now() / 1000),
): string {
  const lines: string[] = [];
  lines.push(`Checkout: ${match.checkoutPath}`);

  if (match.backing) {
    const b = match.backing;
    lines.push(
      `Backing:  ${b.backing} (${b.exists ? "present" : "missing"}, class=${b.backingClass})`,
    );
    lines.push(
      `Holders:  ${b.activeLeases.length} active lease(s), ${b.liveConsumers} live consumer(s), ${b.removedConsumers} removed`,
    );
    for (const lease of b.activeLeases) {
      const heldFor = nowUnix > lease.since ? formatDuration(nowUnix - lease.since) : "0s";
      lines.push(`  - lease pid=${lease.pid} label=${lease.what} held=${heldFor}`);
    }
    if (b.generationAgeSeconds !== null) {
      lines.push(`Age:      ${formatDuration(b.generationAgeSeconds)}`);
    } else if (b.nextEligibleUnix !== null) {
      const remaining = b.nextEligibleUnix - nowUnix;
      lines.push(
        remaining > 0
          ? `Eligible: in ${formatDuration(remaining)} (unix ${b.nextEligibleUnix})`
          : `Eligible: window reached (unix ${b.nextEligibleUnix})`,
      );
    }
    lines.push(
      `Reclaim:  ${b.eligibleForReap ? "eligible" : "protected"} — ${b.reason || "no reason reported"}`,
    );
  } else if (match.consumer) {
    lines.push(
      `Namespace: ${match.consumer.namespace} (state=${match.consumer.state}; backing not listed)`,
    );
  } else {
    lines.push(
      `Backing:  unregistered (${match.report.backings.length} managed backing(s) in user inventory)`,
    );
  }

  if (preview) {
    lines.push("");
    if (preview.kind === "unsupported") {
      lines.push(
        "Reclaim preview: unavailable (installed kache does not support `reclaim --dry-run --json`)",
      );
    } else {
      lines.push(...formatReclaimPreviewLines(preview.report));
    }
  }

  return lines.join("\n");
}

function formatReclaimPreviewLines(report: ReclaimPreviewReport): string[] {
  const lines: string[] = [];
  const vol = report.limitingVolume ? ` on ${report.limitingVolume}` : "";
  lines.push(`Reclaim preview: outcome=${report.outcome}${vol}`);
  if (report.beforeHeadroomBytes !== null || report.afterHeadroomBytes !== null) {
    const before =
      report.beforeHeadroomBytes !== null ? formatBytes(report.beforeHeadroomBytes) : "?";
    const after = report.afterHeadroomBytes !== null ? formatBytes(report.afterHeadroomBytes) : "?";
    lines.push(`  headroom: ${before} -> ${after}`);
  }
  if (report.estimatedReclaimableBytes !== null) {
    lines.push(`  estimated reclaimable: ${formatBytes(report.estimatedReclaimableBytes)}`);
  }
  if (report.shortfallBytes !== null && report.shortfallBytes > 0) {
    lines.push(`  shortfall: ${formatBytes(report.shortfallBytes)}`);
  }
  if (report.skipped.length > 0) {
    lines.push(`  skipped: ${report.skipped.length} path(s)`);
    for (const item of report.skipped.slice(0, 5)) {
      lines.push(`    - ${item.path}: ${item.reason}`);
    }
  }
  return lines;
}

/** Formats the result of `kache_leased_exec` for tool output. */
export function formatLeasedExecResult(result: LeasedExecResult): string {
  const status = result.aborted
    ? "aborted"
    : result.timedOut
      ? "timed_out"
      : result.signal !== null
        ? `signal=${result.signal}`
        : `exit=${result.exitCode ?? "unknown"}`;

  const lines: string[] = [
    `Command: ${result.argv.join(" ")}`,
    `Cwd: ${result.cwd}`,
    `Status: ${status}`,
  ];
  if (result.stdout.length > 0) {
    lines.push("", "--- stdout ---", result.stdout.trimEnd());
    if (result.stdoutTruncated) lines.push("[stdout truncated]");
  }
  if (result.stderr.length > 0) {
    lines.push("", "--- stderr ---", result.stderr.trimEnd());
    if (result.stderrTruncated) lines.push("[stderr truncated]");
  }
  return lines.join("\n");
}
