import { describe, it, expect } from "vitest";
import { sanitizeEnvForChild } from "../src/utils/env-sanitizer.js";

describe("sanitizeEnvForChild", () => {
  const safeEnv: NodeJS.ProcessEnv = {
    PATH: "/usr/bin:/bin",
    HOME: "/home/user",
    USER: "user",
    TERM: "xterm",
    LANG: "en_US.UTF-8",
    PWD: "/home/user/project",
    SHELL: "/bin/bash",
  };

  it("strips AWS credential variables", () => {
    const env = {
      ...safeEnv,
      AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
      AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      AWS_SESSION_TOKEN: "FwoGZXIvYXdzENn//////////token",
      AWS_DEFAULT_REGION: "us-east-1",
    };
    const result = sanitizeEnvForChild(env);
    expect(result.AWS_ACCESS_KEY_ID).toBeUndefined();
    expect(result.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(result.AWS_SESSION_TOKEN).toBeUndefined();
    expect(result.AWS_DEFAULT_REGION).toBeUndefined();
  });

  it("strips GitHub and npm tokens", () => {
    const env = {
      ...safeEnv,
      GITHUB_TOKEN: "ghp_abc123",
      GH_TOKEN: "ghp_xyz456",
      NPM_TOKEN: "npm_abc123",
    };
    const result = sanitizeEnvForChild(env);
    expect(result.GITHUB_TOKEN).toBeUndefined();
    expect(result.GH_TOKEN).toBeUndefined();
    expect(result.NPM_TOKEN).toBeUndefined();
  });

  it("strips generic _SECRET, _KEY, _PASSWORD, _TOKEN suffixed vars", () => {
    const env = {
      ...safeEnv,
      MY_API_KEY: "super-secret-key",
      DB_PASSWORD: "hunter2",
      SERVICE_SECRET: "topsecret",
      AUTH_TOKEN: "bearer-xyz",
      DATABASE_URL: "postgres://user:pass@host/db",
      PGPASSWORD: "dbpassword",
    };
    const result = sanitizeEnvForChild(env);
    expect(result.MY_API_KEY).toBeUndefined();
    expect(result.DB_PASSWORD).toBeUndefined();
    expect(result.SERVICE_SECRET).toBeUndefined();
    expect(result.AUTH_TOKEN).toBeUndefined();
    expect(result.DATABASE_URL).toBeUndefined();
    expect(result.PGPASSWORD).toBeUndefined();
  });

  it("preserves safe system vars", () => {
    const result = sanitizeEnvForChild(safeEnv);
    expect(result.PATH).toBe("/usr/bin:/bin");
    expect(result.HOME).toBe("/home/user");
    expect(result.USER).toBe("user");
    expect(result.TERM).toBe("xterm");
    expect(result.LANG).toBe("en_US.UTF-8");
    expect(result.PWD).toBe("/home/user/project");
    expect(result.SHELL).toBe("/bin/bash");
  });

  it("merges extra env additions after stripping", () => {
    const env = { ...safeEnv, AWS_ACCESS_KEY_ID: "FAKEKEYTEST" };
    const result = sanitizeEnvForChild(env, { MYAPP_VAR: "hello", DEBUG: "1" });
    expect(result.AWS_ACCESS_KEY_ID).toBeUndefined();
    expect(result.MYAPP_VAR).toBe("hello");
    expect(result.DEBUG).toBe("1");
  });

  it("extra env can override safe parent vars (e.g. TERM override)", () => {
    const result = sanitizeEnvForChild(safeEnv, { TERM: "dumb" });
    expect(result.TERM).toBe("dumb");
  });

  it("passPatterns opt-in allows a specific key through", () => {
    const env = { ...safeEnv, AWS_ACCESS_KEY_ID: "AKIATEST", MY_TOKEN: "abc" };
    const result = sanitizeEnvForChild(env, {}, ["AWS_ACCESS_KEY_ID", "MY_TOKEN"]);
    expect(result.AWS_ACCESS_KEY_ID).toBe("AKIATEST");
    expect(result.MY_TOKEN).toBe("abc");
  });

  it("passPatterns prefix glob allows all matching keys", () => {
    const env = { ...safeEnv, CUSTOM_SECRET: "s1", CUSTOM_KEY: "k1", OTHER_SECRET: "s2" };
    const result = sanitizeEnvForChild(env, {}, ["CUSTOM_*"]);
    expect(result.CUSTOM_SECRET).toBe("s1");
    expect(result.CUSTOM_KEY).toBe("k1");
    expect(result.OTHER_SECRET).toBeUndefined();
  });

  it("result contains no undefined values", () => {
    const env = { ...safeEnv, UNDEFINED_VAR: undefined };
    const result = sanitizeEnvForChild(env);
    for (const value of Object.values(result)) {
      expect(typeof value).toBe("string");
    }
  });

  it("strips PYPI_TOKEN and DOCKER_PASSWORD", () => {
    const env = { ...safeEnv, PYPI_TOKEN: "pypi-abc", DOCKER_PASSWORD: "dockerpass" };
    const result = sanitizeEnvForChild(env);
    expect(result.PYPI_TOKEN).toBeUndefined();
    expect(result.DOCKER_PASSWORD).toBeUndefined();
  });
});
