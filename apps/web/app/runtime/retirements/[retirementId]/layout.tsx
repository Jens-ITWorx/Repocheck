import type { ReactNode } from "react";
import { pageMetadata } from "../../../../lib/page-titles";

// The page is a client component, so its document title is declared here.
export const metadata = pageMetadata("/runtime/retirements/[retirementId]");

export default function Layout({ children }: { children: ReactNode }) {
  return children;
}
