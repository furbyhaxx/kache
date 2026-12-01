import { describe, expect, test } from "bun:test";
import { identifySession, resolveHostHarnessPid } from "./identity.ts";

describe("identifySession", () => {
  test("identifies omp root session", () => {
    const id = identifySession({
      file: "/home/u/.omp/agent/sessions/--proj--/2026-12-01_12345678-1234-1234-1234-123456789abc.jsonl",
      id: "12345678-1234-1234-1234-123456789abc",
    });
    expect(id).toEqual({
      kind: "active",
      sessionId: "12345678-1234-1234-1234-123456789abc",
      role: "root",
    });
  });

  test("identifies omp subagent session with distinct child id and parent id", () => {
    const id = identifySession({
      file: "/home/u/.omp/agent/sessions/--proj--/2026-12-01_12345678-1234-1234-1234-123456789abc/Worker.jsonl",
      id: "child-session-1",
    });
    expect(id).toEqual({
      kind: "active",
      sessionId: "child-session-1",
      parentId: "12345678-1234-1234-1234-123456789abc",
      role: "child",
    });
  });

  test("derives distinct child session id when omp child omits own id", () => {
    const id = identifySession({
      file: "/home/u/.omp/agent/sessions/--proj--/2026-12-01_12345678-1234-1234-1234-123456789abc/Worker.jsonl",
      id: "12345678-1234-1234-1234-123456789abc",
    });
    expect(id).toEqual({
      kind: "active",
      sessionId: "12345678-1234-1234-1234-123456789abc:Worker",
      parentId: "12345678-1234-1234-1234-123456789abc",
      role: "child",
    });
  });

  test("identifies pi-bolt and PiG child session from header.parentSession", () => {
    const id = identifySession({
      file: "/home/u/.pi/agent/sessions/--proj--/child.jsonl",
      id: "child-abc",
      header: {
        parentSession:
          "/home/u/.pi/agent/sessions/--proj--/2026-12-01_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl",
      },
    });
    expect(id).toEqual({
      kind: "active",
      sessionId: "child-abc",
      parentId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      role: "child",
    });
  });

  test("disables attribution for --no-session and omp-task directories", () => {
    expect(identifySession({ id: "ephemeral-1" }).kind).toBe("off");
    expect(
      identifySession({
        file: "/tmp/omp-task-99/Worker.jsonl",
        id: "w-1",
      }).kind,
    ).toBe("off");
  });

  test("disables attribution when disabled flag is set", () => {
    expect(
      identifySession({
        file: "/home/u/.omp/agent/sessions/a/2026-12-01_12345678-1234-1234-1234-123456789abc.jsonl",
        id: "12345678-1234-1234-1234-123456789abc",
        disabled: true,
      }).kind,
    ).toBe("off");
  });
});

describe("resolveHostHarnessPid", () => {
  test("returns self pid when running directly inside harness binary", () => {
    const pid = resolveHostHarnessPid(4200, 1000, (p) => (p === 4200 ? "omp" : "fish"));
    expect(pid).toBe(4200);
  });

  test("returns parent pid when running inside PiG JS bridge process", () => {
    const pid = resolveHostHarnessPid(5200, 5100, (p) => (p === 5200 ? "bun" : "pig"));
    expect(pid).toBe(5100);
  });

  test("omits pid when bridge parent is not a recognized harness", () => {
    const pid = resolveHostHarnessPid(6200, 6100, (p) => (p === 6200 ? "bun" : "bash"));
    expect(pid).toBeUndefined();
  });
});
