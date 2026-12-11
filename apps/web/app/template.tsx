import type { ReactNode } from "react";

/**
 * Next.js remounts a template per route segment, so each page change replays
 * the entrance animation while query changes (filters, Nexus focus) do not.
 * A React ViewTransition here remounted Nexus mid-load and aborted its requests.
 */
export default function Template({ children }: { children: ReactNode }) {
  return <div className="workspace-route">{children}</div>;
}
