# vertrilab-web-audit-mcp

Zero-dependency Node.js (`>=20`) CLI and local stdio Model Context Protocol (MCP) server that audits any public URL for Conversion Rate Optimization (CRO), mobile viewport readiness, render-blocking scripts, JSON-LD Schema.org types, HTTP security headers, and 50+ detected web technologies.

- **Zero runtime npm dependencies**: Pure Node.js ESM using built-in `fetch`, `node:dns/promises`, `node:net`, and `node:readline`.
- **SSRF-safe by default**: Blocks `localhost`, `127.*`, `10.*`, `192.168.*`, `172.16-31.*`, `169.254.*`, `[::1]`, IPv4-mapped IPv6, `.local`, `.internal`, embedded credentials, and validates DNS records + every redirect hop before fetching.
- **Two workflows, one package**: Run directly from your terminal (`vertrilab-audit`) or attach to Claude Desktop, Cursor, or Google Antigravity via stdio (`vertrilab-mcp`).

Try the zero-install browser scanner now: [Free Live Browser Audit Widget](https://vertrilab.com/demos/audit-widget.html)

---

## Quickstart

### 1. CLI Usage

Run directly with `npx` (no installation required):

```bash
npx -y vertrilab-web-audit-mcp vertrilab-audit https://example.com
```

Or install globally:

```bash
npm install -g vertrilab-web-audit-mcp
vertrilab-audit https://vertrilab.com
vertrilab-audit https://vertrilab.com --json
```

### 2. MCP Client Configuration

Add `vertrilab-web-audit-mcp` to your `mcp_config.json` (Antigravity, Cursor) or `claude_desktop_config.json` (Claude Desktop):

```json
{
  "mcpServers": {
    "vertrilab-web-audit": {
      "command": "npx",
      "args": ["-y", "vertrilab-web-audit-mcp", "vertrilab-mcp"]
    }
  }
}
```

Or, if installed globally (`npm i -g vertrilab-web-audit-mcp`):

```json
{
  "mcpServers": {
    "vertrilab-web-audit": {
      "command": "vertrilab-mcp"
    }
  }
}
```

---

## MCP Tools Exposed

| Tool | Description | Inputs |
|---|---|---|
| `audit_landing_page` | Full CRO, mobile viewport, render-blocking script, JSON-LD schema, security header, and tech stack audit | `url` (required), `timeoutMs` (optional, default `15000`) |
| `detect_tech_stack` | Fast technology fingerprinting (58 signatures) and HTTP security header presence check | `url` (required), `timeoutMs` (optional, default `15000`) |

### Detected Technologies (58 Signatures)

- **Ecommerce & Payments**: Shopify, Shopify Plus, WooCommerce, BigCommerce, Squarespace Commerce, Stripe, PayPal, Klarna, Afterpay, Recharge
- **CMS & Frameworks**: Next.js, Nuxt, Astro, Remix, SvelteKit, Webflow, WordPress, Ghost, Framer, Wix, React, Vue.js, Tailwind CSS, htmx
- **Analytics, Ads & CRO**: Google Analytics 4 (GA4), Google Tag Manager, Meta Pixel, TikTok Pixel, LinkedIn Insight Tag, Pinterest Tag, PostHog, Mixpanel, Segment, Plausible, Fathom Analytics, Hotjar, Microsoft Clarity, Google Ads
- **Email, CRM, Support & Reviews**: Klaviyo, HubSpot, Intercom, Crisp, Zendesk, Gorgias, Mailchimp, Yotpo, Judge.me, Trustpilot
- **CDN, Hosting, Security & Consent**: Cloudflare, Cloudflare Turnstile, Vercel, Netlify, AWS CloudFront, Fastly, reCAPTCHA, hCaptcha, OneTrust, Cookiebot, Sentry

---

## Sample JSON Output

```json
{
  "url": "https://example.com/",
  "finalUrl": "https://example.com/",
  "httpStatus": 200,
  "responseTimeMs": 142,
  "htmlKb": 28.4,
  "score": 84,
  "technologies": [
    { "name": "Next.js", "category": "Framework", "confidence": "high" },
    { "name": "Cloudflare", "category": "CDN & Security", "confidence": "high" },
    { "name": "Google Analytics 4 (GA4)", "category": "Analytics", "confidence": "high" },
    { "name": "Stripe", "category": "Payments", "confidence": "high" }
  ],
  "jsonLdTypes": ["Organization", "WebSite", "Product"],
  "securityHeaders": {
    "strictTransportSecurity": true,
    "contentSecurityPolicy": true,
    "xFrameOptions": true,
    "xContentTypeOptions": true,
    "referrerPolicy": false,
    "permissionsPolicy": false,
    "presentCount": 4,
    "totalChecked": 6,
    "missing": ["referrer-policy", "permissions-policy"]
  },
  "issues": [
    {
      "id": "render-blocking-scripts",
      "severity": "high",
      "category": "performance",
      "message": "Found 1 render-blocking <script src> tag(s) in <head> without defer/async/module.",
      "recommendation": "Add defer or async (or type=\"module\") to non-critical head scripts."
    },
    {
      "id": "partial-security-headers",
      "severity": "low",
      "category": "security",
      "message": "Missing security header(s): referrer-policy, permissions-policy.",
      "recommendation": "Add the remaining recommended HTTP security headers."
    }
  ]
}
```

---

## Need Browser Audits, Batch Crawling, or a Custom Redesign?

- **Free Live Browser Scanner (no install)**: [https://vertrilab.com/demos/audit-widget.html](https://vertrilab.com/demos/audit-widget.html)
- **Done-for-You `$0` Custom Redesign Preview**: [https://vertrilab.com/](https://vertrilab.com/)
- **Commercial Starter Kits (Instant Download on Contra)**:
  - [Shopify 2.0 Conversion PDP & B2B Quote Drawer Kit ($49)](https://contra.com/products/7xNSVHor-shopify-20-conversion-pdp-and-b2-b-quote-drawer-kit)
  - [Cloudflare Edge CRO Scanner & Serverless Intake Kit ($29)](https://contra.com/products/NOpOrazg-cloudflare-edge-cro-scanner-and-serverless-intake-kit)
- **Cloud-Hosted Apify Store MCP Actors (batch runs & official government APIs)**: [https://apify.com/openfield.liam](https://apify.com/openfield.liam)
  - Austin Commercial Permits
  - WCAG 2.2 Auditor
  - SEC EDGAR Form 4
  - US FDA Recalls
  - Landing Page CRO Auditor

---

## Development & Testing

```bash
npm test
```

Runs the native Node.js test suite (`node --test test/unit.test.js`) covering SSRF blocking, DNS rebinding guards, tech-stack/JSON-LD/CRO scoring, CLI formatting, and MCP JSON-RPC 2.0 stdio transport.

## License & Attribution

MIT License. Copyright (c) 2026 Liam Olse. See [LICENSE](./LICENSE).

Built with AI-assisted engineering (Gemini 4 Neon) under human oversight by Liam Olse, Austin, TX.
