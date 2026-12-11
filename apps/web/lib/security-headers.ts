// Response headers for every web route (docs/security-and-trust.md, "Security
// headers and web controls"; threat model TB1).
//
// The policy is deliberately limited to directives that cannot break the
// workspace: it forbids framing, plugins, <base> rewrites and cross-origin form
// posts. A script/style/connect policy is not set yet because the root layout
// runs an inline theme boot script, Next streams inline flight scripts, and the
// Nexus renderer (three.js / WebGL) has not been browser-verified under a
// restrictive policy. That needs a per-request nonce and a browser regression
// before it can ship.
export const CONTENT_SECURITY_POLICY = [
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "object-src 'none'",
  "form-action 'self'",
].join('; ');

export const SECURITY_HEADERS: readonly { key: string; value: string }[] = [
  // No includeSubDomains or preload: the operator's other hosts are not ours to pin.
  // Browsers ignore this header on plain-HTTP responses.
  { key: 'Strict-Transport-Security', value: 'max-age=31536000' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
  { key: 'Content-Security-Policy', value: CONTENT_SECURITY_POLICY },
];
