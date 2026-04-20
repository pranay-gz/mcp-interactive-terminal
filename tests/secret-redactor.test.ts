import { describe, it, expect } from "vitest";
import { redactSecrets } from "../src/utils/secret-redactor.js";

describe("redactSecrets", () => {
  it("redacts AWS access keys", () => {
    const result = redactSecrets("key: AKIAIOSFODNN7EXAMPLE");
    expect(result).toContain("[REDACTED:AWS_ACCESS_KEY]");
    expect(result).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("redacts GitHub PATs", () => {
    const result = redactSecrets("token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12345");
    expect(result).toContain("[REDACTED:GITHUB_PAT]");
  });

  it("redacts private key headers", () => {
    const result = redactSecrets("-----BEGIN RSA PRIVATE KEY-----\ndata\n-----END RSA PRIVATE KEY-----");
    expect(result).toContain("[REDACTED:PRIVATE_KEY]");
  });

  it("redacts password in URLs", () => {
    const result = redactSecrets("postgres://user:secretpass123@localhost:5432/db");
    expect(result).toContain("[REDACTED:PASSWORD_IN_URL]");
  });

  it("leaves clean text unchanged", () => {
    const text = "Just some normal output with no secrets";
    expect(redactSecrets(text)).toBe(text);
  });

  it("redacts JWT tokens", () => {
    const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const result = redactSecrets(`Authorization: Bearer ${jwt}`);
    expect(result).toContain("[REDACTED:JWT]");
    expect(result).not.toContain(jwt);
  });

  it("redacts generic password assignments", () => {
    const result = redactSecrets("password=mysupersecret123");
    expect(result).toContain("[REDACTED:PASSWORD]");
    expect(result).not.toContain("mysupersecret123");
  });

  it("redacts password: key=value form", () => {
    const result = redactSecrets("password: hunter2abc");
    expect(result).toContain("[REDACTED:PASSWORD]");
  });

  it("redacts Slack tokens", () => {
    const result = redactSecrets("token: xoxb-12345678-abcdefghijk");
    expect(result).toContain("[REDACTED:SLACK_TOKEN]");
    expect(result).not.toContain("xoxb-12345678-abcdefghijk");
  });

  it("redacts Slack bot tokens (xoxp- prefix)", () => {
    const result = redactSecrets("xoxp-123456789-abcdefghijklmno");
    expect(result).toContain("[REDACTED:SLACK_TOKEN]");
  });
});
