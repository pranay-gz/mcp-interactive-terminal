/**
 * Session lifecycle management.
 * Handles creation, lookup, idle cleanup, and resource limits.
 */

import { randomUUID } from "node:crypto";
import { resolve as resolvePath } from "node:path";
import { createTerminal, type TerminalOptions } from "./terminal.js";
import type { Session, SessionInfo, ServerConfig } from "./types.js";
import { audit } from "./utils/audit-logger.js";

const TRUSTED_COMMAND_PREFIXES = [
  "/bin/",
  "/usr/bin/",
  "/usr/local/bin/",
  "/sbin/",
  "/usr/sbin/",
  "/usr/local/sbin/",
  "/opt/homebrew/bin/",
  "/opt/homebrew/sbin/",
  "/snap/bin/",
  "/nix/store/",
];

export class SessionManager {
  private sessions = new Map<string, Session>();
  private idleTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private hasWarnedNoAllowlist = false;

  constructor(private config: ServerConfig) {}

  get sessionCount(): number {
    return this.sessions.size;
  }

  async createSession(options: TerminalOptions & { name?: string }): Promise<Session> {
    // Check limits
    if (this.sessions.size >= this.config.maxSessions) {
      throw new Error(
        `Maximum sessions (${this.config.maxSessions}) reached. Close an existing session first.`
      );
    }

    // Warn once if no command allowlist is configured (C2)
    if (this.config.allowedCommands.length === 0 && !this.hasWarnedNoAllowlist) {
      this.hasWarnedNoAllowlist = true;
      console.error(
        "[security] WARNING: MCP_TERMINAL_ALLOWED_COMMANDS is not set — all commands are permitted. " +
        "Set this variable to a comma-separated allowlist (e.g. bash,python3) to restrict access."
      );
    }

    // Validate command against allowlist/blocklist
    this.validateCommand(options.command);

    // Validate cwd against allowed paths
    this.validatePath(options.cwd);

    const terminal = await createTerminal({ ...options, passEnv: this.config.passEnv });
    const id = randomUUID().slice(0, 8);
    const session: Session = {
      id,
      name: options.name ?? `${options.command}-${id}`,
      command: options.command,
      args: options.args ?? [],
      pid: terminal.pid,
      createdAt: new Date(),
      lastActivity: new Date(),
      isAlive: true,
      terminal,
      pendingDangerousCommands: new Set(),
    };

    this.sessions.set(id, session);

    // Set up idle timeout if configured
    if (this.config.idleTimeout > 0) {
      this.resetIdleTimer(id);
    }

    // Update isAlive on process exit
    const checkAlive = setInterval(() => {
      if (!terminal.isAlive) {
        session.isAlive = false;
        clearInterval(checkAlive);
      }
    }, 1000);

    return session;
  }

  getSession(id: string): Session {
    const session = this.sessions.get(id);
    if (!session) {
      throw new Error(`Session "${id}" not found`);
    }
    // Sync alive status
    session.isAlive = session.terminal.isAlive;
    return session;
  }

  listSessions(): SessionInfo[] {
    return Array.from(this.sessions.values()).map((s) => ({
      session_id: s.id,
      name: s.name,
      command: s.command,
      pid: s.pid,
      is_alive: s.terminal.isAlive,
      created_at: s.createdAt.toISOString(),
    }));
  }

  closeSession(id: string, signal?: string): void {
    const session = this.getSession(id);
    session.terminal.kill(signal);
    session.terminal.dispose();
    session.isAlive = false;
    this.sessions.delete(id);
    this.clearIdleTimer(id);
  }

  closeAll(): void {
    for (const [id] of this.sessions) {
      try {
        this.closeSession(id);
      } catch {
        // Ignore errors during cleanup
      }
    }
  }

  touchSession(id: string): void {
    const session = this.sessions.get(id);
    if (session) {
      session.lastActivity = new Date();
      if (this.config.idleTimeout > 0) {
        this.resetIdleTimer(id);
      }
    }
  }

  /**
   * Check if an absolute path is within the allowed paths list.
   * Returns true if no allowedPaths are configured (unrestricted).
   */
  isPathAllowed(targetPath: string): boolean {
    if (this.config.allowedPaths.length === 0) return true;
    const resolved = resolvePath(targetPath);
    return this.config.allowedPaths.some((allowed) => {
      const resolvedAllowed = resolvePath(allowed);
      return resolved === resolvedAllowed || resolved.startsWith(resolvedAllowed + "/");
    });
  }

  private validatePath(cwd?: string): void {
    if (this.config.allowedPaths.length === 0) return;
    const target = resolvePath(cwd ?? process.cwd());
    if (!this.isPathAllowed(target)) {
      throw new Error(
        `Working directory "${target}" is not in the allowed paths: ${this.config.allowedPaths.join(", ")}`
      );
    }
  }

  private validateCommand(command: string): void {
    const base = command.split("/").pop() ?? command;

    // H2: Absolute paths must resolve to a trusted system directory
    if (command.includes("/")) {
      const resolved = resolvePath(command);
      const trusted = TRUSTED_COMMAND_PREFIXES.some((prefix) => resolved.startsWith(prefix));
      if (!trusted) {
        throw new Error(
          `Command path "${resolved}" is not in a trusted system directory. ` +
          `Use a bare command name (e.g. "bash") or a path under /usr/bin.`
        );
      }
    }

    if (this.config.allowedCommands.length > 0) {
      if (!this.config.allowedCommands.includes(base)) {
        throw new Error(
          `Command "${base}" is not in the allowed list: ${this.config.allowedCommands.join(", ")}`
        );
      }
    }

    if (this.config.blockedCommands.includes(base)) {
      throw new Error(`Command "${base}" is blocked by configuration`);
    }
  }

  private resetIdleTimer(id: string): void {
    this.clearIdleTimer(id);
    const timer = setTimeout(() => {
      const session = this.sessions.get(id);
      if (session) {
        audit("session_idle_timeout", id, { name: session.name });
        try {
          this.closeSession(id);
        } catch {
          // Ignore
        }
      }
    }, this.config.idleTimeout);
    this.idleTimers.set(id, timer);
  }

  private clearIdleTimer(id: string): void {
    const timer = this.idleTimers.get(id);
    if (timer) {
      clearTimeout(timer);
      this.idleTimers.delete(id);
    }
  }
}
