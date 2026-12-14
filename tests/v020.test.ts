import { describe, expect, it } from "vitest";
import { lintRedisContent } from "../src/auditor.js";

describe("redisguard v0.2.0 rules", () => {
  it("flags RDS007-LUA-EVAL-INJECTION and RDS008-MISSING-KEY-TTL", () => {
    const code = 'await redis.eval(`return redis.call("GET", "${key}")`, 0);\nawait redis.set("session:u1", token);\n';
    const f = lintRedisContent(code, "cache.ts");
    expect(f.some((x) => x.rule === "RDS007-LUA-EVAL-INJECTION")).toBe(true);
    expect(f.some((x) => x.rule === "RDS008-MISSING-KEY-TTL")).toBe(true);
  });
});
