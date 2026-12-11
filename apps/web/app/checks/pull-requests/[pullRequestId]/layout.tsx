import type { ReactNode } from "react";
import { pageMetadata } from "../../../../lib/page-titles";

// The page is a client component, so its document title is declared here.
export const metadata = pageMetadata("/checks/pull-requests/[pullRequestId]");

export default function Layout({ children }: { children: ReactNode }) {
  return children;
}
