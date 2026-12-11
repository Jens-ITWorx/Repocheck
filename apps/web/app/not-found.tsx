import Link from "next/link";

export const metadata = { title: "Page not found" };

export default function NotFound() {
  return <section className="workspace-page">
    <h1>Page not found</h1><p>This workspace address is not available.</p>
    <Link href="/">Return to overview</Link>
  </section>;
}
