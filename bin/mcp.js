#!/usr/bin/env node
/**
 * Zero-dependency JSON-RPC 2.0 over stdio MCP server for vertrilab-web-audit-mcp.
 * Exposes `audit_landing_page` and `detect_tech_stack`.
 * Copyright (c) 2026 Liam Olse - MIT License
 */

import fs from "node:fs";
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { auditUrl, detectTechStack } from "../src/scanner.js";

const SERVER_NAME = "vertrilab-web-audit-mcp";
const SERVER_VERSION = "1.0.0";
const SUPPORTED_PROTOCOL_VERSIONS = new Set(["2025-03-26", "2024-11-05"]);

export const TOOLS = [
  {
    name: "audit_landing_page",
    description:
      "Audit any public URL for Conversion Rate Optimization (CRO) score, mobile viewport readiness, render-blocking head scripts, JSON-LD Schema.org types, HTTP security headers, and 50+ detected technologies.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description:
            "Public http:// or https:// URL to audit. Loopback, private RFC1918, link-local, .local, and .internal addresses are blocked.",
        },
        timeoutMs: {
          type: "integer",
          minimum: 500,
          maximum: 30000,
          default: 15000,
          description: "Optional HTTP request timeout in milliseconds.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
    annotations: {
      title: "Audit Landing Page (CRO, Tech, Schema & Security)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "detect_tech_stack",
    description:
      "Fingerprint 50+ web technologies (Shopify, Webflow, Next.js, Klaviyo, GA4, Meta Pixel, Stripe, Cloudflare, etc.) and HTTP security headers on any public URL.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description:
            "Public http:// or https:// URL to inspect. Loopback, private RFC1918, link-local, .local, and .internal addresses are blocked.",
        },
        timeoutMs: {
          type: "integer",
          minimum: 500,
          maximum: 30000,
          default: 15000,
          description: "Optional HTTP request timeout in milliseconds.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
    annotations: {
      title: "Detect Website Tech Stack & Security Headers",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
];

function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: "2.0", id: id ?? null, error: err };
}

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

/**
 * Create a stateless JSON-RPC 2.0 MCP message handler with optional dependency injection for testing.
 */
export function createMcpHandler(deps = {}) {
  const auditFn = deps.auditUrl || auditUrl;
  const techFn = deps.detectTechStack || detectTechStack;

  return async function handleMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return jsonRpcError(msg?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request.");
    }

    const { id, method, params } = msg;
    const isNotification = id === undefined || id === null;

    if (method === "notifications/initialized" || method === "initialized" || method === "notifications/cancelled") {
      return null;
    }

    if (method === "initialize") {
      const requestedVersion = params?.protocolVersion;
      const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requestedVersion)
        ? requestedVersion
        : "2024-11-05";
      return jsonRpcResult(id, {
        protocolVersion,
        capabilities: {
          tools: {
            listChanged: false,
          },
        },
        serverInfo: {
          name: SERVER_NAME,
          version: SERVER_VERSION,
        },
        instructions:
          "Use audit_landing_page for full CRO, viewport, render-blocking script, JSON-LD, security header, and tech stack analysis. Use detect_tech_stack for fast technology fingerprinting.",
      });
    }

    if (method === "ping") {
      return isNotification ? null : jsonRpcResult(id, {});
    }

    if (method === "tools/list") {
      return jsonRpcResult(id, { tools: TOOLS });
    }

    if (method === "tools/call") {
      const toolName = params?.name;
      const args = params?.arguments;
      if (typeof toolName !== "string" || !args || typeof args !== "object") {
        return jsonRpcError(id, -32602, "Invalid tools/call params: expected { name, arguments }.");
      }

      if (toolName !== "audit_landing_page" && toolName !== "detect_tech_stack") {
        return jsonRpcError(id, -32602, `Unknown tool: ${toolName}`);
      }

      if (typeof args.url !== "string" || !args.url.trim()) {
        return jsonRpcResult(id, {
          content: [{ type: "text", text: "Error: 'url' argument must be a non-empty string." }],
          isError: true,
        });
      }

      const timeoutMs =
        typeof args.timeoutMs === "number" && Number.isFinite(args.timeoutMs)
          ? Math.max(500, Math.min(30_000, Math.floor(args.timeoutMs)))
          : 15_000;

      try {
        const result =
          toolName === "audit_landing_page"
            ? await auditFn(args.url, { timeoutMs })
            : await techFn(args.url, { timeoutMs });

        return jsonRpcResult(id, {
          content: [
            {
              type: "text",
              text: JSON.stringify(result, null, 2),
            },
          ],
          structuredContent: result,
          isError: false,
        });
      } catch (err) {
        return jsonRpcResult(id, {
          content: [
            {
              type: "text",
              text: `Audit error [${err?.code || "ERROR"}]: ${err?.message || String(err)}`,
            },
          ],
          isError: true,
        });
      }
    }

    if (isNotification) {
      return null;
    }

    return jsonRpcError(id, -32601, `Method not found: ${method}`);
  };
}

function startStdioServer() {
  const handleMessage = createMcpHandler();
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(`${JSON.stringify(jsonRpcError(null, -32700, "Parse error"))}\n`);
      return;
    }

    try {
      const response = await handleMessage(parsed);
      if (response) {
        process.stdout.write(`${JSON.stringify(response)}\n`);
      }
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify(jsonRpcError(parsed?.id ?? null, -32603, err?.message || "Internal error"))}\n`
      );
    }
  });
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
  startStdioServer();
}
