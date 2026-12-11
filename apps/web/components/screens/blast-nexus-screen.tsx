'use client';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { ComponentBlastScreen } from './component-blast-screen';
import { RuntimeNexusScreen } from './runtime-nexus-screen';
export function BlastNexusScreen() {
  const params = useSearchParams();
  if (params.has('component') || params.has('project') || params.has('sbom')) return <ComponentBlastScreen />;
  if (params.has('host') || params.has('finding')) return <RuntimeNexusScreen blast />;
  return <section className="panel"><p className="eyebrow">Nexus</p><h1>Blast Radius</h1><p>Choose the evidence relationship to explore.</p><p><Link href="/nexus/blast/runtime">Runtime vulnerability → Docker config → workloads → host</Link></p><p><Link href="/nexus/blast/component">Component → SBOM occurrences → artifacts, revisions and projects</Link></p><p>These views have separate evidence boundaries. A Docker config is not joined to a registry manifest or SBOM without a verified binding.</p><Link href="/nexus">Back to Security Universe</Link></section>;
}
