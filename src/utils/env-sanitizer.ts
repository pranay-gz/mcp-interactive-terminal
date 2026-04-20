/**
 * Strip credential-bearing environment variables before passing to child processes.
 *
 * By default any key whose name matches a well-known sensitive pattern is removed.
 * Callers can opt individual keys back in via `passPatterns` (exact key names or
 * simple glob-style prefix patterns ending with "*").
 */

const SENSITIVE_KEY_RE =
  /^(AWS_|GITHUB_TOKEN$|GH_TOKEN$|.*_SECRET$|.*_TOKEN$|.*_KEY$|.*_PASSWORD$|.*_PASSWD$|.*_CREDENTIAL$|.*_CREDENTIALS$|.*_CERT$|.*_PRIVATE_KEY$|.*_API_KEY$|DATABASE_URL$|PGPASSWORD$|MYSQL_PWD$|NPM_TOKEN$|PYPI_TOKEN$|DOCKER_PASSWORD$|DOCKER_HUB_PASSWORD$)/i;

function isSensitive(key: string, passPatterns: string[]): boolean {
  if (!SENSITIVE_KEY_RE.test(key)) return false;
  // Allow-list override: exact match or prefix glob ("AWS_*")
  for (const pattern of passPatterns) {
    if (pattern.endsWith("*")) {
      if (key.startsWith(pattern.slice(0, -1))) return false;
    } else if (key === pattern) {
      return false;
    }
  }
  return true;
}

/**
 * Build a sanitized environment object for a child process.
 *
 * @param parentEnv  The parent process environment (typically `process.env`).
 * @param extraEnv   Additional variables to merge in after sanitization (user-supplied).
 * @param passPatterns  Opt-in keys/prefixes to pass through despite matching the denylist.
 */
export function sanitizeEnvForChild(
  parentEnv: Record<string, string | undefined>,
  extraEnv?: Record<string, string>,
  passPatterns: string[] = [],
): Record<string, string> {
  const result: Record<string, string> = {};

  for (const [key, value] of Object.entries(parentEnv)) {
    if (typeof value === "string" && !isSensitive(key, passPatterns)) {
      result[key] = value;
    }
  }

  // Merge extra env after stripping — user-supplied vars always win
  if (extraEnv) {
    for (const [key, value] of Object.entries(extraEnv)) {
      result[key] = value;
    }
  }

  return result;
}
