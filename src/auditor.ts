import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";
export interface Finding { file: string; line: number; rule: string; severity: Severity; message: string; fix: string; }
export interface AuditReport { scannedFiles: number; totalFindings: number; bySeverity: Record<Severity, number>; findings: Finding[]; }

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const TARGET_EXTS = new Set([".conf", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".yaml", ".yml", ".env"]);

export function lintRedisContent(content: string, fileLabel = "redis.conf"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) return;

    if (/^protected-mode\s+no\b/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RDS001-PROTECTED-MODE-OFF", severity: "critical", message: "Redis protected-mode is disabled, exposing unauthenticated instances.", fix: "Set protected-mode yes and bind to private interfaces." });
    }
    if (/^bind\s+.*0\.0\.0\.0\b/i.test(trimmed)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RDS002-BIND-ALL-INTERFACES", severity: "critical", message: "Redis binds to 0.0.0.0 (all network interfaces).", fix: "Bind strictly to 127.0.0.1 or a private VPC interface IP." });
    }
    if (/\bredis\.keys\s*\(\s*['"]\*['"]|['"]KEYS\s+\*['"]/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RDS003-BLOCKING-KEYS-STAR", severity: "high", message: "KEYS * blocks the single-threaded Redis event loop in production (O(N) outage risk).", fix: "Use incremental SCAN / scanIterator() instead of KEYS *." });
    }
    if (/\b(?:flushall|flushdb)\s*\(/i.test(raw) || /['"]FLUSH(?:ALL|DB)['"]/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RDS004-DANGEROUS-FLUSH-CMD", severity: "critical", message: "FLUSHALL/FLUSHDB command wipes the entire Redis database.", fix: "Disable FLUSHALL/FLUSHDB via rename-command or restrict strictly to test fixtures." });
    }
        if (/\bredis\.eval\s*\(\s*`[^`]*\$\{[^}]+\}/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RDS007-LUA-EVAL-INJECTION", severity: "critical", message: "Template literal interpolated into redis.eval() Lua script (Lua injection risk).", fix: "Pass dynamic values via KEYS/ARGV parameters instead of interpolating into the Lua source." });
    }
    if (/\bredis\.set\s*\(\s*['"`][^'"`]*(?:cache|session|otp|token)[^'"`]*['"`]\s*,[^)]*\)/i.test(raw) && !/\b(?:EX|PX|EXAT|PXAT|ttl)\b/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RDS008-MISSING-KEY-TTL", severity: "medium", message: "Cache/session/OTP Redis key set without an explicit TTL (memory leak & stale-session risk).", fix: "Pass EX/PX expiration option when storing temporary keys in Redis." });
    }
if (/\bredis:\/\/(?!localhost|127\.0\.0\.1)/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "RDS005-PLAINTEXT-REDIS-URL", severity: "medium", message: "Remote Redis connection uses unencrypted redis:// instead of TLS rediss://.", fix: "Upgrade remote Redis connection URLs to rediss://." });
    }
  });

  if (fileLabel.endsWith(".conf") && /\bbind\b/.test(content) && !/^\s*(?:requirepass|user\s+\S+\s+on)/m.test(content)) {
    findings.push({ file: fileLabel, line: 1, rule: "RDS006-MISSING-AUTH-PASS", severity: "critical", message: "redis.conf lacks requirepass or Redis ACL authentication.", fix: "Configure requirepass or Redis 6+ ACL rules." });
  }

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.isFile() && TARGET_EXTS.has(path.extname(e.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    findings.push(...lintRedisContent(fs.readFileSync(fp, "utf8"), path.relative(baseDir, fp) || path.basename(fp)));
  }
  return buildReport(findings, files.length);
}

export function generateHardenedRedisConf(options: { bind?: string; maxmemory?: string } = {}): string {
  const bind = options.bind ?? "127.0.0.1 ::1";
  const maxmemory = options.maxmemory ?? "512mb";
  return `# Hardened Redis production configuration
bind ${bind}
protected-mode yes
port 6379
requirepass CHANGE_ME_STRONG_32_BYTE_SECRET

maxmemory ${maxmemory}
maxmemory-policy allkeys-lru

# Disable destructive administrative commands
rename-command FLUSHALL ""
rename-command FLUSHDB ""
rename-command DEBUG ""
rename-command CONFIG ""
`;
}

export function buildDemoReport(): AuditReport {
  const conf = `bind 0.0.0.0\nprotected-mode no\n`;
  const app = `const client = createClient({ url: "redis://cache.prod.internal:6379" });\nawait redis.keys("*");\nawait redis.flushall();\n`;
  return buildReport([...lintRedisContent(conf, "redis.conf"), ...lintRedisContent(app, "src/cache.ts")], 2);
}
