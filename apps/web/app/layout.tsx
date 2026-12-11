import type { Metadata } from "next";
import { Suspense, type ReactNode } from "react";
import { ConnectionProvider } from "../components/connection-provider";
import { AppShell } from "../components/app-shell";
import { SITE_TITLE, TITLE_TEMPLATE } from "../lib/page-titles";
import { THEME_BOOT_SCRIPT } from "../lib/theme";

import "./globals.css";
import "./shell.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  // Each route sets its own title; the template keeps the product name last.
  title: { default: SITE_TITLE, template: TITLE_TEMPLATE },
  description: "Adaptive Software Security Intelligence",
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  const authMode = process.env.REPOCHECK_WEB_AUTH_MODE ?? 'token';
  if (authMode !== 'token' && authMode !== 'oidc') {
    throw new Error('Invalid web authentication configuration');
  }
  if (authMode === 'oidc' && process.env.REPOCHECK_WEB_ALLOW_DEV_AUTH === 'true') {
    throw new Error('OIDC cannot enable development authentication');
  }
  return (
    <html lang="en" data-scroll-behavior="smooth" suppressHydrationWarning>
      <head>
        <meta name="color-scheme" content="light dark" />
        {/* Applies a pinned colour scheme before first paint; see lib/theme.ts. */}
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT_SCRIPT }} />
      </head>
      <body>
        <Suspense fallback={<p role="status">Loading workspace...</p>}>
          <ConnectionProvider authMode={authMode} allowDevelopment={process.env.REPOCHECK_WEB_ALLOW_DEV_AUTH === "true"}>
            <AppShell>{children}</AppShell>
          </ConnectionProvider>
        </Suspense>
      </body>
    </html>
  );
}
