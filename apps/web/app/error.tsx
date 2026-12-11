"use client";

export default function ErrorPage({ reset }: { reset: () => void }) {
  return <section className="workspace-page" role="alert">
    <h1>This view could not be displayed</h1>
    <p>Retry the view. Your connection remains available in the workspace header.</p>
    <button className="button" onClick={reset}>Retry view</button>
  </section>;
}
