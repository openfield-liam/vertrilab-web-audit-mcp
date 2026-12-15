#!/usr/bin/env node
/**
 * Zero-dependency CLI for vertrilab-web-audit-mcp.
 * Usage: npx vertrilab-audit https://example.com [--json] [--timeout 15000]
 */

import fs from "node:fs";
import { pathToFileURL } from "node:url";
import { auditUrl } from "../src/scanner.js";

const VERSION = "1.0.0";

export function formatReport(report) {
  const lines = [];
  lines.push(`VertriLab Web Audit v${VERSION}`);
  lines.push(`==================================================`);
  lines.push(`URL:           ${report.finalUrl}`);
  lines.push(`HTTP Status:   ${report.httpStatus}`);
  lines.push(`Response Time: ${report.responseTimeMs} ms`);
  lines.push(`HTML Size:     ${report.htmlKb} KB`);
  lines.push(`CRO Score:     ${report.score}/100`);
  lines.push("");

  lines.push(`Detected Technologies (${report.technologies.length}):`);
  if (report.technologies.length === 0) {
    lines.push("  (none detected)");
  } else {
    for (const tech of report.technologies) {
      lines.push(`  - ${tech.name} [${tech.category}]`);
    }
  }
  lines.push("");

  lines.push(`JSON-LD Schema Types (${report.jsonLdTypes.length}):`);
  lines.push(
    report.jsonLdTypes.length > 0
      ? `  ${report.jsonLdTypes.join(", ")}`
      : "  (none detected)"
  );
  lines.push("");

  const sec = report.securityHeaders;
  lines.push(`Security Headers (${sec.presentCount}/${sec.totalChecked} present):`);
  if (sec.missing.length === 0) {
    lines.push("  All 6 core security headers present.");
  } else {
    lines.push(`  Missing: ${sec.missing.join(", ")}`);
  }
  lines.push("");

  lines.push(`Prioritized Issues (${report.issues.length}):`);
  if (report.issues.length === 0) {
    lines.push("  No critical CRO, SEO, or security issues found.");
  } else {
    for (const issue of report.issues) {
      lines.push(`  [${issue.severity.toUpperCase()}] (${issue.category}) ${issue.message}`);
      lines.push(`    Fix: ${issue.recommendation}`);
    }
  }
  lines.push("");
  lines.push("Free browser audit widget: https://vertrilab.com/demos/audit-widget.html");
  lines.push("Request a free $0 custom redesign preview: https://vertrilab.com/");
  return lines.join("\n");
}

function printHelp(write) {
  write(`vertrilab-audit v${VERSION}

Usage:
  vertrilab-audit <url> [--json] [--timeout <ms>]

Options:
  --json             Output full JSON report
  --timeout <ms>     Request timeout in milliseconds (default: 15000)
  -h, --help         Show this help message
  -v, --version      Show version

Examples:
  npx vertrilab-audit https://vertrilab.com
  npx vertrilab-audit https://example.com --json
`);
}

export async function runCli(argv, deps = {}) {
  const stdout = deps.stdout || ((msg) => process.stdout.write(`${msg}\n`));
  const stderr = deps.stderr || ((msg) => process.stderr.write(`${msg}\n`));
  const auditFn = deps.auditUrl || auditUrl;

  let targetUrl = null;
  let jsonMode = false;
  let timeoutMs = 15_000;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      printHelp(stdout);
      return 0;
    }
    if (arg === "-v" || arg === "--version") {
      stdout(VERSION);
      return 0;
    }
    if (arg === "--json") {
      jsonMode = true;
      continue;
    }
    if (arg === "--timeout") {
      const next = argv[i + 1];
      const parsed = Number.parseInt(next, 10);
      if (!next || Number.isNaN(parsed) || parsed < 500) {
        stderr("Error: --timeout requires a valid integer >= 500.");
        return 1;
      }
      timeoutMs = parsed;
      i += 1;
      continue;
    }
    if (arg.startsWith("-")) {
      stderr(`Unknown option: ${arg}`);
      return 1;
    }
    if (!targetUrl) {
      targetUrl = arg;
    }
  }

  if (!targetUrl) {
    printHelp(stderr);
    return 1;
  }

  try {
    const report = await auditFn(targetUrl, { timeoutMs });
    if (jsonMode) {
      stdout(JSON.stringify(report, null, 2));
    } else {
      stdout(formatReport(report));
    }
    return 0;
  } catch (err) {
    const payload = {
      error: err?.message || "Audit failed.",
      code: err?.code || "AUDIT_ERROR",
    };
    if (jsonMode) {
      stderr(JSON.stringify(payload, null, 2));
    } else {
      stderr(`Error [${payload.code}]: ${payload.error}`);
    }
    return 1;
  }
}

function isMain() {
  if (!process.argv[1]) return false;
  try {
    const resolved = fs.realpathSync(process.argv[1]);
    return import.meta.url === pathToFileURL(resolved).href;
  } catch {
    return false;
  }
}

if (isMain()) {
  const code = await runCli(process.argv.slice(2));
  process.exit(code);
}
