import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("redisguard", () => {
  it("catches protected-mode no, bind 0.0.0.0, missing auth, KEYS *, FLUSHALL & plaintext redis://", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("RDS001-PROTECTED-MODE-OFF")).toBe(true);
    expect(rules.has("RDS002-BIND-ALL-INTERFACES")).toBe(true);
    expect(rules.has("RDS003-BLOCKING-KEYS-STAR")).toBe(true);
    expect(rules.has("RDS004-DANGEROUS-FLUSH-CMD")).toBe(true);
    expect(rules.has("RDS005-PLAINTEXT-REDIS-URL")).toBe(true);
    expect(rules.has("RDS006-MISSING-AUTH-PASS")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
