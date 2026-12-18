/**
 * dsh-crlf-shield - stateful audit service (scan workspace, live write-intent alerts, generator).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { readJsonBody, sendJson } from "./auth.mjs";
import { generate } from "./generator.mjs";
import { isEligibleFile, scanText } from "./scanner.mjs";

export function getDefaultStorageDir() {
  const dshHome = process.env.DSH_HOME || path.join(os.homedir(), ".dsh");
  const dir = path.join(dshHome, "dsh-crlf-shield");
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

const SKIP_DIRS = new Set(["node_modules", "dist", "build", "coverage", ".next", "venv", ".venv", "__pycache__", "vendor", "target"]);

function walkFiles(rootDir, maxFiles = 500) {
  const out = [];
  const walk = (dir, depth = 0) => {
    if (depth > 7 || out.length >= maxFiles) return;
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.name.startsWith(".") || SKIP_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full, depth + 1);
      else if (isEligibleFile(full)) out.push(full);
    }
  };
  walk(rootDir, 0);
  return out;
}

export function createAuditService({ storageDir = getDefaultStorageDir(), defaultCwd = process.cwd() } = {}) {
  const reportPath = path.join(storageDir, "last-scan.json");
  const liveAlerts = [];

  function loadLastScan() {
    try { if (fs.existsSync(reportPath)) return JSON.parse(fs.readFileSync(reportPath, "utf8")); } catch {}
    return null;
  }

  function observeWriteIntent(targetPath, content) {
    if (!targetPath || !content || !isEligibleFile(targetPath)) return [];
    const findings = scanText(content, targetPath);
    if (findings.length > 0) {
      liveAlerts.unshift({ timestamp: new Date().toISOString(), file: targetPath, count: findings.length, findings: findings.slice(0, 8) });
      if (liveAlerts.length > 20) liveAlerts.length = 20;
    }
    return findings;
  }

  function scanWorkspace({ cwd = defaultCwd, files = [] } = {}) {
    const targetRoot = path.resolve(defaultCwd, String(cwd || defaultCwd));
    const targetFiles = Array.isArray(files) && files.length > 0
      ? files.map((f) => path.resolve(targetRoot, String(f))).filter((f) => fs.existsSync(f) && isEligibleFile(f))
      : walkFiles(targetRoot);
    const findings = [];
    for (const f of targetFiles) {
      try {
        const text = fs.readFileSync(f, "utf8");
        const rel = path.relative(targetRoot, f).replace(/\\/g, "/") || path.basename(f);
        findings.push(...scanText(text, rel));
      } catch {}
    }
    const report = {
      ok: true,
      timestamp: new Date().toISOString(),
      cwd: targetRoot,
      filesScanned: targetFiles.length,
      totalFindings: findings.length,
      criticalCount: findings.filter((f) => f.severity === "CRITICAL").length,
      findings,
    };
    try { fs.writeFileSync(reportPath, JSON.stringify(report, null, 2), "utf8"); } catch {}
    return report;
  }

  async function handleHttp(req, res, { route, method }) {
    if (method === "GET" && route === "/state") { sendJson(res, 200, { ok: true, liveAlerts, lastScan: loadLastScan() }); return; }
    if (method === "POST" && route === "/scan") { sendJson(res, 200, scanWorkspace(await readJsonBody(req))); return; }
    if (method === "POST" && route === "/generate") { sendJson(res, 200, generate(await readJsonBody(req))); return; }
    sendJson(res, 404, { ok: false, error: "not-found" });
  }

  return { observeWriteIntent, scanWorkspace, generate, handleHttp };
}
