import { describe, it, expect, afterEach } from "vitest";
import { statSync, unlinkSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";
import { configureAudit, audit } from "../src/utils/audit-logger.js";

function tmpLog(): string {
  return join(tmpdir(), `mcp-audit-test-${randomUUID()}.log`);
}

describe("configureAudit", () => {
  const createdFiles: string[] = [];

  afterEach(() => {
    // Reset audit path and clean up temp files
    configureAudit(undefined);
    for (const f of createdFiles) {
      try { unlinkSync(f); } catch { /* ignore */ }
    }
    createdFiles.length = 0;
  });

  it("creates log file with mode 0o600 when it does not exist", () => {
    const path = tmpLog();
    createdFiles.push(path);
    configureAudit(path);
    expect(existsSync(path)).toBe(true);
    const mode = statSync(path).mode & 0o777;
    expect(mode).toBe(0o600);
  });

  it("does not recreate or truncate an existing log file", () => {
    const path = tmpLog();
    createdFiles.push(path);
    // First configure + write
    configureAudit(path);
    audit("server_start");
    const sizeBefore = statSync(path).size;
    // Second configure call should not truncate
    configureAudit(path);
    const sizeAfter = statSync(path).size;
    expect(sizeAfter).toBe(sizeBefore);
  });

  it("appends JSON lines to the file on audit() calls", () => {
    const path = tmpLog();
    createdFiles.push(path);
    configureAudit(path);
    audit("server_start");
    audit("session_create", "abc123", { command: "bash" });
    const lines = readFileSync(path, "utf8").trim().split("\n");
    expect(lines.length).toBe(2);
    const first = JSON.parse(lines[0]);
    expect(first.event).toBe("server_start");
    const second = JSON.parse(lines[1]);
    expect(second.event).toBe("session_create");
    expect(second.session).toBe("abc123");
    expect(second.detail?.command).toBe("bash");
  });

  it("each log line is valid JSON with ts, event fields", () => {
    const path = tmpLog();
    createdFiles.push(path);
    configureAudit(path);
    audit("command", "sess1", { input: "ls -la" });
    const line = readFileSync(path, "utf8").trim();
    const entry = JSON.parse(line);
    expect(typeof entry.ts).toBe("string");
    expect(entry.event).toBe("command");
    expect(entry.session).toBe("sess1");
  });

  it("does nothing when no file path is configured", () => {
    configureAudit(undefined);
    // Should not throw
    expect(() => audit("server_stop")).not.toThrow();
  });
});
