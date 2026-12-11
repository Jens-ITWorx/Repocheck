"use client";

import Link from "next/link";

import { ApiError } from "../../lib/api";
import { TRUNCATION_TEXT, componentLabel, pathsPath, readPaths } from "../../lib/software-graph";
import { useApiQuery } from "../connection-provider";
import { AsyncState, PageHeader } from "../ui";

function invalid(): ApiError {
  return new ApiError("The path response could not be verified.", 502, "INVALID_GRAPH_RESPONSE");
}

export function SbomPathsScreen({ sbomId, bomRef }: { sbomId: string; bomRef: string }) {
  const query = useApiQuery<unknown>(bomRef ? pathsPath(sbomId, bomRef) : null);
  const data = query.data === null ? null : readPaths(query.data, sbomId, bomRef);
  const error = query.error ?? (!query.loading && query.data !== null && !data ? invalid() : null);

  return <div className="workspace-page">
    <PageHeader eyebrow="Dependency paths" title={data ? componentLabel(data.target) : "Dependency paths"}
      description="How the SBOM declares this component is pulled in. A declared path is not proof that the code is reachable at runtime."
      actions={<Link className="button button--quiet" href={`/sboms/${sbomId}`}>Back to SBOM</Link>} />
    {!bomRef && <p role="alert">Choose a component from the SBOM to see its paths.</p>}
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {data && <section className="section" aria-labelledby="paths-title">
      <div className="section-heading"><h2 id="paths-title">Declared paths</h2>
        <span className="muted">{data.startsFrom === "root" ? "From the SBOM's subject" : "From components nothing else depends on"}; shortest first</span></div>
      {data.paths.length === 0 && <p>The document declares no dependency path to this component{data.truncationReason ? " within the search bounds" : ""}. That does not mean it is unused.</p>}
      {data.paths.length > 0 && <ol className="stack path-list" aria-label="Dependency paths">
        {data.paths.map((path, index) => <li key={index}>
          <ol className="path-steps" aria-label={`Path ${index + 1} with ${path.length} components`}>
            {path.map((step, position) => <li key={step.bomRef} data-step={position === 0 ? "start" : position === path.length - 1 ? "target" : "via"}>
              {position > 0 && <span className="path-steps__link" aria-hidden="true"> → </span>}
              <span className="path-steps__node">{position === path.length - 1 ? <strong>{componentLabel(step)}</strong> : componentLabel(step)}</span>
            </li>)}
          </ol>
        </li>)}
      </ol>}
      {data.truncationReason && <p className="muted">{TRUNCATION_TEXT[data.truncationReason]}</p>}
    </section>}
  </div>;
}
