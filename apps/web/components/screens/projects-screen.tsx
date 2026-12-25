"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import type { Page, ProjectDTO } from "../../lib/types";
import { useApiQuery } from "../connection-provider";
import { formatTimestamp, pageParams, appendQuery } from "../../lib/view-models";
import { AsyncState, PageHeader, Pagination, ShortId } from "../ui";
import { CreateProjectForm } from "./inventory-registration-forms";

export function ProjectsScreen() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const cursor = searchParams.get("cursor");
  const queryPath = appendQuery("/api/v1/projects", pageParams(50, cursor));
  const { data, loading, error, reload } = useApiQuery<Page<ProjectDTO>>(queryPath);

  return (
    <div className="workspace-page">
      <PageHeader compact title="Projects" description="Open a project to review its risk, repositories and scans." />
      <section className="section" aria-labelledby="projects-list-title">
        <div className="section-heading"><h2 id="projects-list-title">Project inventory</h2><span className="muted">Newest projects first</span></div>
        <CreateProjectForm onCreated={project => router.push(`/projects/${project.projectId}`)} onRefresh={() => {
          if (cursor) router.replace("/projects");
          else reload();
        }} />
        <AsyncState loading={loading} error={error} empty={data?.items.length === 0} emptyTitle={cursor ? undefined : "No projects yet"} emptyMessage={cursor ? "No more projects on this page." : "Projects group the repositories of one product or team. Once a project has repositories and scans, this list leads to its risk, repositories and scan history. An administrator registers the first project with the form above."} emptyAction={cursor ? undefined : <Link href="/help#getting-started">Read the getting started steps</Link>} onRetry={reload} />
        {data && data.items.length > 0 && (
          <div className="table-wrap">
            <table className="data-table">
              <caption className="muted">Project inventory, sorted by creation time</caption>
              <thead><tr><th scope="col">Project</th><th scope="col">Slug</th><th scope="col">Created</th><th scope="col">Project identifier</th></tr></thead>
              <tbody>{data.items.map((project) => (
                <tr key={project.projectId}>
                  <th scope="row"><Link href={`/projects/${project.projectId}`}>{project.name}</Link></th>
                  <td>{project.slug}</td>
                  <td>{formatTimestamp(project.createdAt)}</td>
                  <td><ShortId value={project.projectId} /></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
        {data && <Pagination nextCursor={data.nextCursor} onNext={() => {
          if (data.nextCursor) router.push(appendQuery("/projects", pageParams(50, data.nextCursor)));
        }} onReset={cursor ? () => router.push("/projects?limit=50") : undefined} loading={loading} />}
      </section>
    </div>
  );
}
