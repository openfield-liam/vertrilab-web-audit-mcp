/**
 * Zero-dependency SSRF-safe HTML, security header, JSON-LD, tech-stack, and CRO analyzer.
 * Copyright (c) 2026 Liam Olse - MIT License
 */

import dns from "node:dns/promises";
import net from "node:net";

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_REDIRECTS = 5;
const MAX_HTML_BYTES = 5 * 1024 * 1024;
const USER_AGENT = "vertrilab-web-audit-mcp/1.0 (+https://vertrilab.com/)";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata",
]);

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".localdomain",
  ".arpa",
];

/**
 * Declarative technology signature table (58 technologies across 5 categories).
 * Each matcher inspects lowercased/raw HTML and normalized lowercase headers.
 */
const TECH_SIGNATURES = [
  // Ecommerce & Payments
  {
    name: "Shopify",
    category: "Ecommerce",
    html: [/cdn\.shopify\.com/i, /Shopify\.theme/i, /shopify-section/i],
    headers: [["x-shopify-stage", /.+/], ["x-sorting-hat-podid", /.+/]],
  },
  {
    name: "Shopify Plus",
    category: "Ecommerce",
    html: [/Shopify\.checkout/i, /shopify-plus/i],
    headers: [],
  },
  {
    name: "WooCommerce",
    category: "Ecommerce",
    html: [/woocommerce/i, /wc-ajax=/i, /wp-content\/plugins\/woocommerce/i],
    headers: [],
  },
  {
    name: "BigCommerce",
    category: "Ecommerce",
    html: [/cdn\d*\.bigcommerce\.com/i, /bigcommerce\.com\/s-/i],
    headers: [["x-bc-storefront-type", /.+/]],
  },
  {
    name: "Squarespace Commerce",
    category: "Ecommerce",
    html: [/static1\.squarespace\.com/i, /Squarespace\.Commerce/i],
    headers: [["server", /Squarespace/i]],
  },
  {
    name: "Stripe",
    category: "Payments",
    html: [/js\.stripe\.com/i, /stripe\.com\/v3/i, /checkout\.stripe\.com/i],
    headers: [],
  },
  {
    name: "PayPal",
    category: "Payments",
    html: [/paypal\.com\/sdk\/js/i, /paypalobjects\.com/i],
    headers: [],
  },
  {
    name: "Klarna",
    category: "Payments",
    html: [/x\.klarnacdn\.net/i, /klarna-placement/i],
    headers: [],
  },
  {
    name: "Afterpay",
    category: "Payments",
    html: [/js\.afterpay\.com/i, /afterpay-placement/i],
    headers: [],
  },
  {
    name: "Recharge",
    category: "Ecommerce",
    html: [/rechargepayments\.com/i, /rechargecdn\.com/i],
    headers: [],
  },

  // CMS & Frameworks
  {
    name: "Next.js",
    category: "Framework",
    html: [/__NEXT_DATA__/i, /\/_next\/static\//i, /next-route-announcer/i],
    headers: [["x-powered-by", /Next\.js/i], ["x-nextjs-cache", /.+/]],
  },
  {
    name: "Nuxt",
    category: "Framework",
    html: [/__NUXT__/i, /\/_nuxt\//i],
    headers: [],
  },
  {
    name: "Astro",
    category: "Framework",
    html: [/<astro-island/i, /name=["']generator["'][^>]*content=["'][^"']*Astro/i],
    headers: [],
  },
  {
    name: "Remix",
    category: "Framework",
    html: [/__remixContext/i, /__remixManifest/i],
    headers: [],
  },
  {
    name: "SvelteKit",
    category: "Framework",
    html: [/__sveltekit_/i, /\/_app\/immutable\//i],
    headers: [],
  },
  {
    name: "Webflow",
    category: "CMS",
    html: [/website-files\.com/i, /data-wf-page=/i, /webflow\.js/i],
    headers: [],
  },
  {
    name: "WordPress",
    category: "CMS",
    html: [/\/wp-content\//i, /\/wp-includes\//i, /name=["']generator["'][^>]*content=["']WordPress/i],
    headers: [["x-pingback", /xmlrpc\.php/i]],
  },
  {
    name: "Ghost",
    category: "CMS",
    html: [/name=["']generator["'][^>]*content=["']Ghost/i, /ghost\.io\/public/i],
    headers: [["x-ghost-cache-status", /.+/]],
  },
  {
    name: "Framer",
    category: "CMS",
    html: [/framerusercontent\.com/i, /data-framer-hydrate/i, /framer\.com\/m\//i],
    headers: [],
  },
  {
    name: "Wix",
    category: "CMS",
    html: [/static\.wixstatic\.com/i, /wix-warmup-data/i],
    headers: [["x-wix-request-id", /.+/]],
  },
  {
    name: "React",
    category: "Frontend",
    html: [/data-reactroot/i, /react-dom/i, /__reactFiber/i],
    headers: [],
  },
  {
    name: "Vue.js",
    category: "Frontend",
    html: [/data-v-[0-9a-f]{4,}/i, /vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js/i],
    headers: [],
  },
  {
    name: "Tailwind CSS",
    category: "Styling",
    html: [/tailwindcss/i, /cdn\.tailwindcss\.com/i],
    headers: [],
  },
  {
    name: "htmx",
    category: "Frontend",
    html: [/htmx\.org/i, /\bhx-(?:get|post|swap|target)=/i],
    headers: [],
  },

  // Analytics & Tag Management
  {
    name: "Google Analytics 4 (GA4)",
    category: "Analytics",
    html: [/gtag\(\s*['"]config['"]\s*,\s*['"]G-[A-Z0-9]+/i, /googletagmanager\.com\/gtag\/js\?id=G-/i],
    headers: [],
  },
  {
    name: "Google Tag Manager",
    category: "Tag Manager",
    html: [/googletagmanager\.com\/gtm\.js/i, /GTM-[A-Z0-9]{5,}/],
    headers: [],
  },
  {
    name: "Meta Pixel",
    category: "Advertising",
    html: [/connect\.facebook\.net\/[^"']*fbevents\.js/i, /fbq\(\s*['"]init['"]/i],
    headers: [],
  },
  {
    name: "TikTok Pixel",
    category: "Advertising",
    html: [/analytics\.tiktok\.com/i, /ttq\.load\(/i],
    headers: [],
  },
  {
    name: "LinkedIn Insight Tag",
    category: "Advertising",
    html: [/snap\.licdn\.com\/li\.lms-analytics/i, /_linkedin_partner_id/i],
    headers: [],
  },
  {
    name: "Pinterest Tag",
    category: "Advertising",
    html: [/s\.pinimg\.com\/ct\/core\.js/i, /pintrk\(\s*['"]load['"]/i],
    headers: [],
  },
  {
    name: "PostHog",
    category: "Analytics",
    html: [/(?:app|us|eu)\.i?\.?posthog\.com/i, /posthog\.init\(/i],
    headers: [],
  },
  {
    name: "Mixpanel",
    category: "Analytics",
    html: [/cdn\.mxpnl\.com/i, /mixpanel\.init\(/i],
    headers: [],
  },
  {
    name: "Segment",
    category: "Analytics",
    html: [/cdn\.segment\.com\/analytics\.js/i, /analytics\.load\(/i],
    headers: [],
  },
  {
    name: "Plausible",
    category: "Analytics",
    html: [/plausible\.io\/js\//i],
    headers: [],
  },
  {
    name: "Fathom Analytics",
    category: "Analytics",
    html: [/cdn\.usefathom\.com\/script\.js/i],
    headers: [],
  },
  {
    name: "Hotjar",
    category: "CRO & Heatmaps",
    html: [/static\.hotjar\.com/i, /hjid\s*:/i],
    headers: [],
  },
  {
    name: "Microsoft Clarity",
    category: "CRO & Heatmaps",
    html: [/clarity\.ms\/tag\//i],
    headers: [],
  },
  {
    name: "Google Ads",
    category: "Advertising",
    html: [/AW-[0-9]{7,}/, /googleadservices\.com\/pagead/i],
    headers: [],
  },

  // Email, CRM, Support & Reviews
  {
    name: "Klaviyo",
    category: "Email & CRM",
    html: [/static\.klaviyo\.com/i, /klaviyo\.com\/onsite/i],
    headers: [],
  },
  {
    name: "HubSpot",
    category: "Email & CRM",
    html: [/js\.hs-scripts\.com/i, /js\.hsforms\.net/i, /hs-analytics\.net/i],
    headers: [],
  },
  {
    name: "Intercom",
    category: "Support",
    html: [/widget\.intercom\.io/i, /Intercom\(\s*['"]boot['"]/i],
    headers: [],
  },
  {
    name: "Crisp",
    category: "Support",
    html: [/client\.crisp\.chat/i, /\$crisp/i],
    headers: [],
  },
  {
    name: "Zendesk",
    category: "Support",
    html: [/static\.zdassets\.com/i],
    headers: [],
  },
  {
    name: "Gorgias",
    category: "Support",
    html: [/config\.gorgias\.chat/i],
    headers: [],
  },
  {
    name: "Mailchimp",
    category: "Email & CRM",
    html: [/chimpstatic\.com/i, /list-manage\.com\/subscribe/i],
    headers: [],
  },
  {
    name: "Yotpo",
    category: "Reviews",
    html: [/staticw2\.yotpo\.com/i],
    headers: [],
  },
  {
    name: "Judge.me",
    category: "Reviews",
    html: [/cdn\.judge\.me/i, /jdgm-widget/i],
    headers: [],
  },
  {
    name: "Trustpilot",
    category: "Reviews",
    html: [/widget\.trustpilot\.com/i],
    headers: [],
  },

  // CDN, Hosting, Security & Consent
  {
    name: "Cloudflare",
    category: "CDN & Security",
    html: [/challenges\.cloudflare\.com/i, /static\.cloudflareinsights\.com/i],
    headers: [["cf-ray", /.+/], ["server", /^cloudflare$/i]],
  },
  {
    name: "Cloudflare Turnstile",
    category: "Security",
    html: [/challenges\.cloudflare\.com\/turnstile/i, /cf-turnstile/i],
    headers: [],
  },
  {
    name: "Vercel",
    category: "Hosting",
    html: [],
    headers: [["x-vercel-id", /.+/], ["server", /^vercel$/i]],
  },
  {
    name: "Netlify",
    category: "Hosting",
    html: [],
    headers: [["x-nf-request-id", /.+/], ["server", /^netlify$/i]],
  },
  {
    name: "AWS CloudFront",
    category: "CDN",
    html: [],
    headers: [["x-amz-cf-id", /.+/], ["via", /CloudFront/i]],
  },
  {
    name: "Fastly",
    category: "CDN",
    html: [],
    headers: [["x-fastly-request-id", /.+/], ["x-served-by", /^cache-/i]],
  },
  {
    name: "reCAPTCHA",
    category: "Security",
    html: [/google\.com\/recaptcha/i, /gstatic\.com\/recaptcha/i],
    headers: [],
  },
  {
    name: "hCaptcha",
    category: "Security",
    html: [/js\.hcaptcha\.com/i, /h-captcha/i],
    headers: [],
  },
  {
    name: "OneTrust",
    category: "Consent",
    html: [/cdn\.cookielaw\.org/i, /optanon/i],
    headers: [],
  },
  {
    name: "Cookiebot",
    category: "Consent",
    html: [/consent\.cookiebot\.com/i],
    headers: [],
  },
  {
    name: "Sentry",
    category: "Monitoring",
    html: [/browser\.sentry-cdn\.com/i, /Sentry\.init\(/i],
    headers: [],
  },
];

const SECURITY_HEADER_KEYS = [
  ["strictTransportSecurity", "strict-transport-security"],
  ["contentSecurityPolicy", "content-security-policy"],
  ["xFrameOptions", "x-frame-options"],
  ["xContentTypeOptions", "x-content-type-options"],
  ["referrerPolicy", "referrer-policy"],
  ["permissionsPolicy", "permissions-policy"],
];

export class SsrfBlockedError extends Error {
  constructor(message) {
    super(message);
    this.name = "SsrfBlockedError";
    this.code = "SSRF_BLOCKED";
  }
}

/**
 * Strip IPv6 brackets and trailing dots for uniform IP/host validation.
 */
function normalizeHost(hostname) {
  return String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
}

/**
 * Check if a dotted IPv4 address falls inside loopback, RFC1918, link-local, CGNAT, or reserved ranges.
 */
function isPrivateIpv4(ip) {
  const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

/**
 * Extract embedded IPv4 from ::ffff:a.b.c.d or Node-normalized ::ffff:xxxx:yyyy.
 */
function extractMappedIpv4(ipv6) {
  const lower = ipv6.toLowerCase();
  if (!lower.startsWith("::ffff:")) return null;
  const tail = lower.slice(7);
  if (net.isIP(tail) === 4) return tail;
  const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
  if (!hexMatch) return null;
  const hi = Number.parseInt(hexMatch[1], 16);
  const lo = Number.parseInt(hexMatch[2], 16);
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * Determine if an IPv4 or IPv6 literal is private, loopback, link-local, or non-routable.
 */
export function isPrivateIp(rawIp) {
  const ip = normalizeHost(rawIp).split("%")[0];
  const version = net.isIP(ip);
  if (version === 4) {
    return isPrivateIpv4(ip);
  }
  if (version === 6) {
    const mapped = extractMappedIpv4(ip);
    if (mapped) return isPrivateIpv4(mapped);

    const compressed = ip.toLowerCase();
    if (compressed === "::" || compressed === "::1" || compressed === "0:0:0:0:0:0:0:1" || compressed === "0:0:0:0:0:0:0:0") {
      return true;
    }
    const firstHextet = compressed.split(":")[0] || "0";
    const firstWord = Number.parseInt(firstHextet, 16);
    if (Number.isNaN(firstWord)) return true;
    // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
    if ((firstWord & 0xfe00) === 0xfc00) return true;
    if ((firstWord & 0xffc0) === 0xfe80) return true;
    if ((firstWord & 0xff00) === 0xff00) return true;
    return false;
  }
  return false;
}

/**
 * Validate a URL string syntactically against SSRF rules before any DNS or network call.
 */
export function validatePublicUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new SsrfBlockedError("URL must be a non-empty string.");
  }

  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfBlockedError(`Invalid URL: ${rawUrl}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(`Blocked URL scheme "${parsed.protocol}". Only http: and https: are allowed.`);
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError("Blocked URL containing embedded credentials.");
  }

  const host = normalizeHost(parsed.hostname);
  if (!host) {
    throw new SsrfBlockedError("URL hostname is empty.");
  }

  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_SUFFIXES.some((suffix) => host.endsWith(suffix))) {
    throw new SsrfBlockedError(`Blocked internal or local hostname: ${host}`);
  }

  if (net.isIP(host) !== 0) {
    if (isPrivateIp(host)) {
      throw new SsrfBlockedError(`Blocked private or reserved IP address: ${host}`);
    }
    return parsed;
  }

  // Reject single-label hostnames (e.g. http://redis or http://intranet)
  if (!host.includes(".")) {
    throw new SsrfBlockedError(`Blocked single-label hostname: ${host}`);
  }

  return parsed;
}

/**
 * Validate URL and resolve DNS to ensure no A/AAAA record points to a private network.
 */
export async function assertSafeDestination(rawUrl, resolveDns = null) {
  const parsed = validatePublicUrl(rawUrl);
  const host = normalizeHost(parsed.hostname);

  if (net.isIP(host) !== 0) {
    return parsed;
  }

  const resolver = resolveDns || ((hostname) => dns.lookup(hostname, { all: true }));
  let records;
  try {
    records = await resolver(host);
  } catch (err) {
    throw new Error(`DNS resolution failed for ${host}: ${err?.message || err}`);
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`DNS resolution returned no records for ${host}.`);
  }

  for (const record of records) {
    const address = typeof record === "string" ? record : record?.address;
    if (!address || isPrivateIp(address)) {
      throw new SsrfBlockedError(`Blocked DNS target ${host} resolving to private IP ${address || "unknown"}.`);
    }
  }

  return parsed;
}

/**
 * Normalize headers from Headers, plain object, or array entries into a lowercase Record<string, string>.
 */
function normalizeHeaders(headersInput) {
  const out = {};
  if (!headersInput) return out;
  if (typeof headersInput.forEach === "function") {
    headersInput.forEach((val, key) => {
      out[String(key).toLowerCase()] = String(val);
    });
    return out;
  }
  for (const [key, val] of Object.entries(headersInput)) {
    if (val !== undefined && val !== null) {
      out[String(key).toLowerCase()] = Array.isArray(val) ? val.join(", ") : String(val);
    }
  }
  return out;
}

/**
 * Detect technologies from HTML and normalized HTTP response headers.
 */
export function detectTechnologies(html, headersMap) {
  const detected = [];
  for (const sig of TECH_SIGNATURES) {
    const htmlMatches = sig.html.filter((re) => re.test(html)).length;
    const headerMatch = sig.headers.some(([headerName, re]) => {
      const val = headersMap[headerName];
      return typeof val === "string" && re.test(val);
    });
    if (htmlMatches > 0 || headerMatch) {
      detected.push({
        name: sig.name,
        category: sig.category,
        confidence: headerMatch || htmlMatches >= 2 ? "high" : "medium",
      });
    }
  }
  return detected;
}

/**
 * Recursively collect unique @type entries from parsed JSON-LD values.
 */
function collectJsonLdTypes(node, typesSet) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdTypes(item, typesSet);
    return;
  }
  if (node["@type"]) {
    const t = node["@type"];
    if (Array.isArray(t)) {
      for (const entry of t) {
        if (typeof entry === "string" && entry.trim()) typesSet.add(entry.trim());
      }
    } else if (typeof t === "string" && t.trim()) {
      typesSet.add(t.trim());
    }
  }
  if (Array.isArray(node["@graph"])) {
    collectJsonLdTypes(node["@graph"], typesSet);
  }
  for (const [key, value] of Object.entries(node)) {
    if (key !== "@type" && key !== "@graph" && value && typeof value === "object") {
      collectJsonLdTypes(value, typesSet);
    }
  }
}

/**
 * Parse <script type="application/ld+json"> blocks and return { types, invalidCount }.
 */
export function extractJsonLdTypes(html) {
  const typesSet = new Set();
  let invalidCount = 0;
  const regex = /<script\b[^>]*\btype=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = regex.exec(html)) !== null) {
    const raw = match[1].trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      collectJsonLdTypes(parsed, typesSet);
    } catch {
      invalidCount += 1;
    }
  }
  return {
    types: Array.from(typesSet),
    invalidCount,
  };
}

/**
 * Inspect presence of core HTTP security headers.
 */
export function inspectSecurityHeaders(headersMap) {
  const result = {};
  const missing = [];
  let presentCount = 0;

  for (const [prop, headerKey] of SECURITY_HEADER_KEYS) {
    const present = Boolean(headersMap[headerKey] && headersMap[headerKey].trim().length > 0);
    result[prop] = present;
    if (present) {
      presentCount += 1;
    } else {
      missing.push(headerKey);
    }
  }

  return {
    ...result,
    presentCount,
    totalChecked: SECURITY_HEADER_KEYS.length,
    missing,
  };
}

/**
 * Strip HTML tags to plain text for lightweight content and CTA inspection.
 */
function stripTags(snippet) {
  return String(snippet || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

/**
 * Analyze HTML + headers + transport metadata and return structured CRO/technical audit.
 */
export function analyzeHtml(html, headersInput = {}, meta = {}) {
  const safeHtml = typeof html === "string" ? html : "";
  const headersMap = normalizeHeaders(headersInput);
  const url = meta.url || "https://example.com/";
  const finalUrl = meta.finalUrl || url;
  const httpStatus = meta.httpStatus ?? 200;
  const responseTimeMs = meta.responseTimeMs ?? 0;
  const htmlKb = Number((Buffer.byteLength(safeHtml, "utf8") / 1024).toFixed(1));

  const technologies = detectTechnologies(safeHtml, headersMap);
  const { types: jsonLdTypes, invalidCount: invalidJsonLdCount } = extractJsonLdTypes(safeHtml);
  const securityHeaders = inspectSecurityHeaders(headersMap);

  const issues = [];
  let score = 100;

  const addIssue = (id, severity, category, penalty, message, recommendation) => {
    score -= penalty;
    issues.push({ id, severity, category, message, recommendation });
  };

  // 1. HTTPS check
  if (!finalUrl.startsWith("https://")) {
    addIssue(
      "no-https",
      "high",
      "security",
      12,
      "Final destination does not use HTTPS.",
      "Serve the page over HTTPS with a 301 redirect from HTTP."
    );
  }

  // 2. Mobile viewport check
  const viewportMatch = /<meta\b[^>]*name=["']viewport["'][^>]*>/i.exec(safeHtml);
  if (!viewportMatch) {
    addIssue(
      "missing-viewport",
      "high",
      "mobile",
      15,
      "Missing <meta name=\"viewport\"> tag.",
      "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"> inside <head>."
    );
  } else {
    const vpTag = viewportMatch[0];
    if (!/width\s*=\s*device-width/i.test(vpTag)) {
      addIssue(
        "viewport-not-responsive",
        "medium",
        "mobile",
        8,
        "Viewport meta tag does not set width=device-width.",
        "Set content=\"width=device-width, initial-scale=1\" for mobile responsiveness."
      );
    }
    if (/user-scalable\s*=\s*(?:no|0)|maximum-scale\s*=\s*1(?:\.0+)?(?:\D|$)/i.test(vpTag)) {
      addIssue(
        "viewport-zoom-locked",
        "medium",
        "accessibility",
        5,
        "Viewport disables pinch-to-zoom (user-scalable=no or maximum-scale=1).",
        "Remove user-scalable=no and allow zoom >= 2x for WCAG 2.2 compliance."
      );
    }
  }

  // 3. Render-blocking scripts & stylesheets in <head>
  const headMatch = /<head\b[^>]*>([\s\S]*?)<\/head>/i.exec(safeHtml);
  const headHtml = headMatch ? headMatch[1] : safeHtml.slice(0, 20_000);

  const headScriptTags = headHtml.match(/<script\b[^>]*\bsrc=["'][^"']+["'][^>]*>/gi) || [];
  const blockingScripts = headScriptTags.filter((tag) => {
    const isAsyncOrDefer = /\b(?:async|defer)\b/i.test(tag);
    const isModule = /\btype=["']module["']/i.test(tag);
    return !isAsyncOrDefer && !isModule;
  });
  if (blockingScripts.length > 0) {
    const penalty = Math.min(12, blockingScripts.length * 4);
    addIssue(
      "render-blocking-scripts",
      "high",
      "performance",
      penalty,
      `Found ${blockingScripts.length} render-blocking <script src> tag(s) in <head> without defer/async/module.`,
      "Add defer or async (or type=\"module\") to non-critical head scripts."
    );
  }

  const headStylesheets = (headHtml.match(/<link\b[^>]*rel=["']stylesheet["'][^>]*>/gi) || []).filter(
    (tag) => !/media=["']print["']/i.test(tag)
  );
  if (headStylesheets.length > 3) {
    addIssue(
      "excessive-stylesheets",
      "medium",
      "performance",
      4,
      `Found ${headStylesheets.length} blocking external stylesheets in <head>.`,
      "Inline critical CSS and defer non-critical stylesheets."
    );
  }

  // 4. Title, meta description, canonical, Open Graph
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(safeHtml);
  const titleText = titleMatch ? stripTags(titleMatch[1]) : "";
  if (!titleText) {
    addIssue("missing-title", "high", "seo", 8, "Missing <title> element.", "Add a concise value-driven <title> (30-60 characters).");
  } else if (titleText.length < 10 || titleText.length > 75) {
    addIssue(
      "title-length",
      "low",
      "seo",
      3,
      `Title length is ${titleText.length} chars (recommended 10-70).`,
      "Tighten <title> so primary offer and brand stay visible in SERPs."
    );
  }

  const descMatch =
    /<meta\b[^>]*name=["']description["'][^>]*content=["']([^"']*)["'][^>]*>/i.exec(safeHtml) ||
    /<meta\b[^>]*content=["']([^"']*)["'][^>]*name=["']description["'][^>]*>/i.exec(safeHtml);
  const descText = descMatch ? descMatch[1].trim() : "";
  if (!descText) {
    addIssue(
      "missing-meta-description",
      "medium",
      "seo",
      6,
      "Missing meta description.",
      "Add <meta name=\"description\"> summarizing the outcome and CTA (70-155 chars)."
    );
  } else if (descText.length < 40 || descText.length > 165) {
    addIssue(
      "meta-description-length",
      "low",
      "seo",
      2,
      `Meta description length is ${descText.length} chars (recommended 40-165).`,
      "Adjust meta description length to avoid search truncation."
    );
  }

  if (!/<link\b[^>]*rel=["']canonical["'][^>]*>/i.test(safeHtml)) {
    addIssue(
      "missing-canonical",
      "low",
      "seo",
      3,
      "Missing <link rel=\"canonical\"> tag.",
      "Add a self-referencing canonical URL to consolidate duplicate URL signals."
    );
  }

  if (!/<meta\b[^>]*property=["']og:(?:title|image)["'][^>]*>/i.test(safeHtml)) {
    addIssue(
      "missing-open-graph",
      "low",
      "cro",
      3,
      "Missing Open Graph metadata (og:title / og:image).",
      "Add og:title, og:description, and og:image so shared links render rich previews."
    );
  }

  // 5. H1 structure
  const h1Matches = safeHtml.match(/<h1\b[^>]*>[\s\S]*?<\/h1>/gi) || [];
  if (h1Matches.length === 0) {
    addIssue("missing-h1", "high", "cro", 8, "No <h1> headline found.", "Add a single clear above-the-fold <h1> communicating the core value proposition.");
  } else if (h1Matches.length > 1) {
    addIssue("multiple-h1", "low", "seo", 4, `Found ${h1Matches.length} <h1> elements.`, "Use one primary <h1> per page and <h2>-<h3> for sub-sections.");
  }

  // 6. Primary CTA & Trust signals (CRO)
  const interactiveTags = safeHtml.match(/<(?:a|button|input)\b[^>]*>[\s\S]{0,200}?(?:<\/(?:a|button)>|\/?>)/gi) || [];
  const ctaPattern = /\b(get started|start|try|buy|shop|add to cart|book|request|schedule|sign up|join|claim|audit|demo|contact|pricing|download|order)\b/i;
  const hasCta = interactiveTags.some((el) => ctaPattern.test(stripTags(el)) || ctaPattern.test(el));
  if (!hasCta) {
    addIssue(
      "weak-or-missing-cta",
      "high",
      "cro",
      10,
      "No clear conversion call-to-action (CTA) button or link detected.",
      "Add an unmistakable primary CTA button above the fold (e.g., Book Audit, Start Trial, Add to Cart)."
    );
  }

  const bodyText = stripTags(safeHtml);
  const hasTrustSignal = /\b(testimonial|review|rated|stars|customers|trusted by|guarantee|money[- ]back|refund|verified|case study|soc\s*2|ssl|secure checkout)\b/i.test(
    bodyText
  );
  if (!hasTrustSignal) {
    addIssue(
      "missing-trust-signals",
      "medium",
      "cro",
      5,
      "No obvious social proof or risk-reversal trust signals detected.",
      "Add customer proof, specific metrics, or a clear guarantee near your primary CTA."
    );
  }

  // 7. JSON-LD Schema
  if (invalidJsonLdCount > 0) {
    addIssue(
      "invalid-json-ld",
      "medium",
      "seo",
      5,
      `Found ${invalidJsonLdCount} malformed JSON-LD script block(s).`,
      "Validate <script type=\"application/ld+json\"> blocks with strict JSON syntax."
    );
  } else if (jsonLdTypes.length === 0) {
    addIssue(
      "missing-json-ld",
      "medium",
      "seo",
      5,
      "No JSON-LD structured data found.",
      "Add Schema.org JSON-LD (Organization, WebSite, Product/Offer, or FAQPage) for rich results and AI search visibility."
    );
  }

  // 8. Image alt attributes
  const imgTags = safeHtml.match(/<img\b[^>]*>/gi) || [];
  const missingAltCount = imgTags.filter((tag) => !/\balt\s*=\s*["'][^"']*["']/i.test(tag)).length;
  if (missingAltCount > 0) {
    addIssue(
      "images-missing-alt",
      "medium",
      "accessibility",
      5,
      `${missingAltCount} of ${imgTags.length} <img> tag(s) are missing an alt attribute.`,
      "Add descriptive alt text to informative images (and alt=\"\" to decorative images)."
    );
  }

  // 9. HTML Payload Size
  if (htmlKb > 600) {
    addIssue(
      "heavy-html-payload",
      "high",
      "performance",
      12,
      `HTML document size is ${htmlKb} KB (>600 KB bloat).`,
      "Strip inline base64 assets, oversized hydration state, or unused DOM nodes."
    );
  } else if (htmlKb > 250) {
    addIssue(
      "large-html-payload",
      "medium",
      "performance",
      6,
      `HTML document size is ${htmlKb} KB (>250 KB).`,
      "Trim inline scripts/styles or split non-critical HTML payloads."
    );
  }

  // 10. Security Headers
  if (securityHeaders.missing.length >= 3) {
    addIssue(
      "missing-security-headers",
      "medium",
      "security",
      6,
      `Missing ${securityHeaders.missing.length} security header(s): ${securityHeaders.missing.join(", ")}.`,
      "Configure HSTS, CSP, X-Content-Type-Options, X-Frame-Options, and Referrer-Policy at the edge."
    );
  } else if (securityHeaders.missing.length > 0) {
    addIssue(
      "partial-security-headers",
      "low",
      "security",
      3,
      `Missing security header(s): ${securityHeaders.missing.join(", ")}.`,
      "Add the remaining recommended HTTP security headers."
    );
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(score)));

  return {
    url,
    finalUrl,
    httpStatus,
    responseTimeMs,
    htmlKb,
    score: clampedScore,
    technologies,
    jsonLdTypes,
    securityHeaders,
    issues,
  };
}

/**
 * Fetch a public URL safely (blocking SSRF and validating every redirect hop) and return the audit report.
 */
export async function auditUrl(rawUrl, options = {}) {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const resolveDns = options.resolveDns ?? null;

  let currentUrl = (await assertSafeDestination(rawUrl, resolveDns)).toString();
  const startedAt = Date.now();

  let response;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      response = await fetchImpl(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "user-agent": USER_AGENT,
          accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
      });
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) break;
      if (hop === maxRedirects) {
        throw new Error(`Exceeded maximum redirect hops (${maxRedirects}).`);
      }
      const nextUrl = new URL(location, currentUrl).toString();
      currentUrl = (await assertSafeDestination(nextUrl, resolveDns)).toString();
      continue;
    }

    break;
  }

  const rawText = await response.text();
  const truncatedHtml =
    Buffer.byteLength(rawText, "utf8") > MAX_HTML_BYTES
      ? rawText.slice(0, MAX_HTML_BYTES)
      : rawText;

  const responseTimeMs = Date.now() - startedAt;

  return analyzeHtml(truncatedHtml, response.headers, {
    url: rawUrl,
    finalUrl: currentUrl,
    httpStatus: response.status,
    responseTimeMs,
  });
}

/**
 * Convenience helper focusing on detected technologies and security headers for a public URL.
 */
export async function detectTechStack(rawUrl, options = {}) {
  const report = await auditUrl(rawUrl, options);
  return {
    url: report.url,
    finalUrl: report.finalUrl,
    httpStatus: report.httpStatus,
    responseTimeMs: report.responseTimeMs,
    count: report.technologies.length,
    technologies: report.technologies,
    securityHeaders: report.securityHeaders,
  };
}
