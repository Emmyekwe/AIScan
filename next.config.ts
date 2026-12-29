import type { NextConfig } from "next";

/**
 * Cache Components / Partial Prerendering are deliberately off: every page
 * reads the database per request anyway, and PPR's static shell cannot carry
 * the per-request CSP nonce that src/proxy.ts issues. A security scanner
 * should pass its own CSP rule (no 'unsafe-inline' scripts).
 */
const securityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), payment=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  // The TypeScript compiler (used by the AST analyser) is large; keep it as a
  // runtime require instead of bundling it into server chunks.
  serverExternalPackages: ["typescript"],
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
  // Sign-in and sign-up are a modal now (src/components/AuthModal.tsx); old links keep working. The query (?next=) carries over.
  async redirects() {
    return [
      { source: "/signin", destination: "/?auth=signin", permanent: false },
      { source: "/signup", destination: "/?auth=signup", permanent: false },
      { source: "/disclaimer", destination: "/terms#disclaimer", permanent: false },
    ];
  },
  async headers() {
    return [
      { source: "/:path*", headers: securityHeaders },
      // API responses are never cached by shared caches.
      { source: "/api/:path*", headers: [{ key: "Cache-Control", value: "no-store" }] },
    ];
  },
};

export default nextConfig;
