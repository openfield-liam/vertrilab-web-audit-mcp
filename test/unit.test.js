import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  SsrfBlockedError,
  analyzeHtml,
  assertSafeDestination,
  auditUrl,
  isPrivateIp,
  validatePublicUrl,
} from "../src/scanner.js";
import { formatReport, runCli } from "../bin/cli.js";
import { TOOLS, createMcpHandler } from "../bin/mcp.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");

test("SSRF protection rejects all loopback, private, link-local, metadata, and non-HTTP URLs", async () => {
  const blockedUrls = [
    "http://localhost/admin",
    "http://localhost:8080",
    "http://127.0.0.1/",
    "http://127.255.0.1:9000",
    "http://10.0.0.1/internal",
    "http://192.168.1.1/",
    "http://172.16.0.1/",
    "http://172.31.255.254/",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://printer.local/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://redis:6379/",
    "file:///etc/passwd",
    "ftp://example.com/file",
    "https://user:secret@example.com/",
  ];

  for (const target of blockedUrls) {
    assert.throws(
      () => validatePublicUrl(target),
      SsrfBlockedError,
      `Expected SSRF rejection for ${target}`
    );
  }

  // Public boundary IPs and public domains pass syntactic validation
  assert.doesNotThrow(() => validatePublicUrl("https://vertrilab.com/"));
  assert.doesNotThrow(() => validatePublicUrl("http://172.32.0.1/"));
  assert.equal(isPrivateIp("172.16.5.4"), true);
  assert.equal(isPrivateIp("172.32.5.4"), false);
  assert.equal(isPrivateIp("::ffff:7f00:1"), true);

  // DNS rebinding protection: domain resolving to private IP must be rejected
  await assert.rejects(
    () =>
      assertSafeDestination("https://rebind.example.com/", async () => [
        { address: "10.20.30.40" },
      ]),
    SsrfBlockedError
  );

  await assert.doesNotReject(() =>
    assertSafeDestination("https://example.com/", async () => [
      { address: "93.184.216.34" },
    ])
  );
});

test("auditUrl blocks redirect hops targeting private network", async () => {
  const mockFetch = async () => ({
    status: 302,
    headers: new Headers({ location: "http://169.254.169.254/latest/meta-data/" }),
    text: async () => "",
  });

  await assert.rejects(
    () =>
      auditUrl("https://example.com/", {
        fetchImpl: mockFetch,
        resolveDns: async () => [{ address: "93.184.216.34" }],
      }),
    SsrfBlockedError
  );
});

test("analyzeHtml detects technologies, JSON-LD types, security headers, and computes accurate CRO score", () => {
  const highScoringHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Acme Storefront - Fast Conversion Optimization</title>
  <meta name="description" content="Boost Shopify conversion rates with instant mobile checkout audits and verified speed improvements.">
  <link rel="canonical" href="https://acme.example.com/">
  <meta property="og:title" content="Acme Storefront">
  <meta property="og:image" content="https://acme.example.com/og.png">
  <script defer src="https://cdn.shopify.com/s/files/theme.js"></script>
  <script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC12345"></script>
  <script src="https://static.klaviyo.com/onsite/js/klaviyo.js" defer></script>
  <script src="https://js.stripe.com/v3/" defer></script>
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@graph": [
      { "@type": "Organization", "name": "Acme" },
      { "@type": "Product", "name": "Speed Kit", "offers": { "@type": "Offer", "price": "49" } }
    ]
  }
  </script>
</head>
<body>
  <h1>Ship Faster Storefronts That Convert</h1>
  <p>Trusted by 1,200+ verified Shopify merchants with a 30-day money-back guarantee.</p>
  <a href="/start" class="btn">Get Started Now</a>
  <img src="/hero.webp" alt="Storefront speed dashboard preview">
  <script>fbq('init', '123456');</script>
</body>
</html>`;

  const strongHeaders = {
    server: "cloudflare",
    "cf-ray": "8abc123-DFW",
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
  };

  const goodReport = analyzeHtml(highScoringHtml, strongHeaders, {
    url: "https://acme.example.com/",
    finalUrl: "https://acme.example.com/",
    httpStatus: 200,
    responseTimeMs: 95,
  });

  assert.equal(goodReport.score, 100);
  assert.equal(goodReport.issues.length, 0);
  assert.deepEqual(goodReport.jsonLdTypes, ["Organization", "Product", "Offer"]);
  assert.equal(goodReport.securityHeaders.presentCount, 6);
  assert.equal(goodReport.securityHeaders.missing.length, 0);

  const techNames = goodReport.technologies.map((t) => t.name);
  for (const expected of [
    "Shopify",
    "Google Analytics 4 (GA4)",
    "Klaviyo",
    "Stripe",
    "Meta Pixel",
    "Cloudflare",
  ]) {
    assert.ok(techNames.includes(expected), `Expected ${expected} in detected technologies`);
  }

  // Poor landing page check
  const poorHtml = `<html><head>
    <script src="/blocking-a.js"></script>
    <script src="/blocking-b.js"></script>
  </head><body>
    <div>Welcome to our site</div>
    <img src="/logo.png">
  </body></html>`;

  const poorReport = analyzeHtml(poorHtml, {}, {
    url: "http://poor.example.com/",
    finalUrl: "http://poor.example.com/",
    httpStatus: 200,
    responseTimeMs: 420,
  });

  assert.ok(poorReport.score < 40, `Expected low score, got ${poorReport.score}`);
  const issueIds = new Set(poorReport.issues.map((i) => i.id));
  for (const id of [
    "no-https",
    "missing-viewport",
    "render-blocking-scripts",
    "missing-title",
    "missing-h1",
    "weak-or-missing-cta",
    "missing-json-ld",
    "images-missing-alt",
    "missing-security-headers",
  ]) {
    assert.ok(issueIds.has(id), `Expected issue ${id}`);
  }
});

test("CLI formatting and runCli handle JSON mode, text mode, and SSRF errors", async () => {
  const sampleReport = analyzeHtml(
    `<html><head><meta name="viewport" content="width=device-width, initial-scale=1"><title>Example Brand Offer</title></head><body><h1>Main Headline</h1><button>Book Audit</button></body></html>`,
    { "x-vercel-id": "iad1::abc" },
    { url: "https://example.com/", finalUrl: "https://example.com/", httpStatus: 200, responseTimeMs: 50 }
  );

  const formatted = formatReport(sampleReport);
  assert.match(formatted, /VertriLab Web Audit v1\.0\.0/);
  assert.match(formatted, /Vercel \[Hosting\]/);
  assert.match(formatted, /https:\/\/vertrilab\.com\/demos\/audit-widget\.html/);

  const outLines = [];
  const errLines = [];
  const codeOk = await runCli(["https://example.com/", "--json"], {
    stdout: (s) => outLines.push(s),
    stderr: (s) => errLines.push(s),
    auditUrl: async () => sampleReport,
  });
  assert.equal(codeOk, 0);
  assert.equal(errLines.length, 0);
  const parsed = JSON.parse(outLines.join("\n"));
  assert.equal(parsed.finalUrl, "https://example.com/");

  const ssrfOut = [];
  const ssrfErr = [];
  const codeBlocked = await runCli(["http://127.0.0.1/secret"], {
    stdout: (s) => ssrfOut.push(s),
    stderr: (s) => ssrfErr.push(s),
  });
  assert.equal(codeBlocked, 1);
  assert.match(ssrfErr.join("\n"), /SSRF_BLOCKED/);
});

test("MCP handler supports initialize, notifications/initialized, tools/list, and tools/call", async () => {
  const sampleAudit = analyzeHtml(
    `<html><head><meta name="viewport" content="width=device-width, initial-scale=1"><title>Next App</title><script>window.__NEXT_DATA__={}</script></head><body><h1>Hello</h1><a href="/go">Start</a></body></html>`,
    { "cf-ray": "123-AUS" },
    { url: "https://example.com/", finalUrl: "https://example.com/", httpStatus: 200, responseTimeMs: 70 }
  );

  const handler = createMcpHandler({
    auditUrl: async () => sampleAudit,
    detectTechStack: async () => ({
      url: sampleAudit.url,
      finalUrl: sampleAudit.finalUrl,
      httpStatus: 200,
      responseTimeMs: 70,
      count: sampleAudit.technologies.length,
      technologies: sampleAudit.technologies,
      securityHeaders: sampleAudit.securityHeaders,
    }),
  });

  const initRes = await handler({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2024-11-05", clientInfo: { name: "test", version: "1.0" } },
  });
  assert.equal(initRes.result.protocolVersion, "2024-11-05");
  assert.equal(initRes.result.serverInfo.name, "vertrilab-web-audit-mcp");

  const notifRes = await handler({
    jsonrpc: "2.0",
    method: "notifications/initialized",
  });
  assert.equal(notifRes, null);

  const listRes = await handler({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(listRes.result.tools.length, TOOLS.length);
  assert.deepEqual(
    listRes.result.tools.map((t) => t.name),
    ["audit_landing_page", "detect_tech_stack"]
  );

  const auditCallRes = await handler({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "audit_landing_page", arguments: { url: "https://example.com/" } },
  });
  assert.equal(auditCallRes.result.isError, false);
  const parsedAudit = JSON.parse(auditCallRes.result.content[0].text);
  assert.equal(parsedAudit.score, sampleAudit.score);

  const techCallRes = await handler({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "detect_tech_stack", arguments: { url: "https://example.com/" } },
  });
  assert.equal(techCallRes.result.isError, false);
  const parsedTech = JSON.parse(techCallRes.result.content[0].text);
  assert.ok(parsedTech.technologies.some((t) => t.name === "Cloudflare"));

  const unknownToolRes = await handler({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: { name: "nonexistent_tool", arguments: { url: "https://example.com/" } },
  });
  assert.equal(unknownToolRes.error.code, -32602);
});

test("MCP stdio server process handles real stdio JSON-RPC initialize, tools/list, and SSRF rejection", async () => {
  const child = spawn(process.execPath, [path.join(PKG_ROOT, "bin/mcp.js")], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  const responses = [];
  let buffer = "";

  child.stdout.on("data", (chunk) => {
    buffer += chunk.toString("utf8");
    const lines = buffer.split("\n");
    buffer = lines.pop() || "";
    for (const line of lines) {
      if (line.trim()) responses.push(JSON.parse(line));
    }
  });

  const send = (obj) => child.stdin.write(`${JSON.stringify(obj)}\n`);

  send({ jsonrpc: "2.0", id: 10, method: "initialize", params: { protocolVersion: "2024-11-05" } });
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  send({ jsonrpc: "2.0", id: 11, method: "tools/list" });
  send({
    jsonrpc: "2.0",
    id: 12,
    method: "tools/call",
    params: { name: "audit_landing_page", arguments: { url: "http://192.168.0.1/" } },
  });

  await new Promise((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error("Timed out waiting for MCP stdio responses")), 5000);
    const check = setInterval(() => {
      if (responses.length >= 3) {
        clearInterval(check);
        clearTimeout(deadline);
        resolve();
      }
    }, 20);
  });

  child.stdin.end();
  await new Promise((resolve) => child.on("close", resolve));

  assert.equal(responses[0].id, 10);
  assert.equal(responses[0].result.serverInfo.name, "vertrilab-web-audit-mcp");
  assert.equal(responses[1].id, 11);
  assert.equal(responses[1].result.tools.length, 2);
  assert.equal(responses[2].id, 12);
  assert.equal(responses[2].result.isError, true);
  assert.match(responses[2].result.content[0].text, /SSRF_BLOCKED/);
});
