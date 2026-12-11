import type { NextConfig } from "next";
import path from "node:path";
import { SECURITY_HEADERS } from "./lib/security-headers";

// Accept pre-rename VULNWEAVE_* settings until a deployment uses REPOCHECK_*.
for (const [key, value] of Object.entries(process.env)) {
  if (key.startsWith("VULNWEAVE_") && value !== undefined) {
    const renamed = `REPOCHECK_${key.slice("VULNWEAVE_".length)}`;
    process.env[renamed] ??= value;
  }
}

const nextConfig: NextConfig = {
  output: "standalone",
  outputFileTracingRoot: path.join(__dirname, "../.."),
  transpilePackages: ["@repocheck/nexus"],
  reactStrictMode: true,
  poweredByHeader: false,
  async headers() {
    return [{ source: "/:path*", headers: [...SECURITY_HEADERS] }];
  },
};

export default nextConfig;
