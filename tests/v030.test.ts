import { describe, expect, it } from "vitest";
import { generateHardenedRedisConf, lintRedisContent } from "../src/auditor.js";

describe("redisguard v0.3.0 hardened redis.conf generator", () => {
  it("generates a hardened redis.conf with 0 lint findings", () => {
    const conf = generateHardenedRedisConf({ maxmemory: "1gb" });
    expect(conf).toContain("protected-mode yes");
    expect(conf).toContain("maxmemory 1gb");
    expect(lintRedisContent(conf, "redis.conf")).toHaveLength(0);
  });
});
