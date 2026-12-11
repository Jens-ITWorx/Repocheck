import type { NexusEdge, NexusEntityRef, NexusNode, NexusScene } from '@repocheck/nexus/types';
import { nexusFocus, nexusNodeId } from '@repocheck/nexus/selection';
import { sbomComponentBlastUrl } from './nexus-component.ts';
import { artifactPassportsPage, artifactProvenancePage, artifactReleasePage, artifactSbomCataloguePage } from './artifact-digest.ts';
import { sbomArtifactDetailUrl } from './sboms.ts';
import { referencedManifestProofPage, runtimeArtifactEvidencePage, runtimeArtifactPage, runtimeInventoryPage, type RuntimeArtifactResult } from './runtime-artifact-links.ts';

/** The focus comes from the admitted scene. An SBOM moves across catalogue pages. */
export function runtimeArtifactReplayScope(result: RuntimeArtifactResult, focused: NexusEntityRef | null) {
  const focusedSbom = focused?.type === 'sbom' && result.sboms.some(row => row.sbomId === focused.id) ? focused.id : null;
  const sbomId = result.sbomId ?? focusedSbom;
  const scope = runtimeArtifactPage(result.collectorId, result.snapshotId, result.configDigest,
    result.componentId, result.artifactDigest, result.sourceInventoryDigest, sbomId);
  if (!focused || focused.type === 'sbom' && focusedSbom === null) return { href: scope, sbomId };
  const focus = new URLSearchParams({ focus: nexusFocus(focused) });
  if (!sbomId && result.offset > 0) focus.set('focusOffset', String(result.offset));
  return { href: `${scope}&${focus}`, sbomId };
}

/** Catalogue links carry only the digest of the selected manifest. */
export function runtimeArtifactManifestLinks(digest: unknown): { label: string; href: string }[] {
  const provenance = artifactProvenancePage(digest);
  const sboms = artifactSbomCataloguePage(digest);
  const releases = artifactReleasePage(digest);
  const passports = artifactPassportsPage(digest);
  if (!provenance || !sboms || !releases || !passports) return [];
  return [
    { label: 'Search provenance for this digest', href: provenance },
    { label: 'SBOM catalogue for this digest', href: sboms },
    { label: 'Release readiness for this digest', href: releases },
    { label: 'Security Passports for this digest', href: passports },
  ];
}

/** Link an admitted node to the applicable read views, without making new graph claims. */
export function runtimeArtifactEntityLinks(node: NexusNode, result?: RuntimeArtifactResult): { label: string; href: string }[] {
  if (!node.detailHref) return [];
  switch (node.kind) {
    case 'artifact': {
      const proofHref = result ? referencedManifestProofPage(result, node.entityRef.id) : null;
      return [
        ...runtimeArtifactManifestLinks(node.entityRef.id),
        ...(proofHref ? [{ label: 'Open referenced manifest proof scope', href: proofHref }] : []),
      ];
    }
    case 'sbom': {
      const evidenceHref = runtimeArtifactEvidencePage(node.metrics.evidenceId);
      const pathsHref = sbomComponentBlastUrl(node.metrics.componentId, node.entityRef.id);
      return [
        { label: 'Open SBOM declaration', href: node.detailHref },
        ...(evidenceHref ? [{ label: 'Open evidence metadata', href: evidenceHref }] : []),
        ...(pathsHref ? [{ label: 'Declared component paths', href: pathsHref }] : []),
      ];
    }
    case 'component': return [{ label: 'Open component details', href: node.detailHref }];
    case 'collector': return [{ label: 'Open selected inventory snapshot', href: node.detailHref }];
    case 'runtime_image': return [
      { label: 'Open configuration in selected inventory', href: node.detailHref },
      { label: 'Completed scans from this observation', href: `${node.detailHref}#runtime-observation-scans` },
    ];
    default: return [];
  }
}

/** Only validated explicit query results enter this ephemeral projection. */
export function buildRuntimeArtifactScene(result: RuntimeArtifactResult): NexusScene {
  const { offset } = result;
  const nodes: NexusNode[] = [], edges: NexusEdge[] = [];
  function node(ref: NexusEntityRef, label: string, state: string, href: string | null, metrics: NexusNode['metrics']): string {
    const id = nexusNodeId(ref);
    nodes.push({ id, entityRef: ref, kind: ref.type, label, clusterId: null, semanticState: state, riskBand: null, detailHref: href, metrics, flags: ['Ephemeral content query; no security or current runtime assessment.'] });
    return id;
  }
  function edge(source: string, target: string, kind: NexusEdge['kind']) { edges.push({ id: JSON.stringify([kind, source, target]), source, target, kind }); }
  const hostHref = runtimeInventoryPage(result.collectorId, result.snapshotId, result.componentId, null, result.artifactDigest, result.sourceInventoryDigest, result.sbomId);
  const host = node({ type: 'collector', id: result.collectorId }, 'Observed Collector', 'collector_reported_at_snapshot', hostHref, { snapshotId: result.snapshotId, observedAt: result.observedAt, sourceInventoryDigest: result.sourceInventoryDigest });
  const config = node({ type: 'runtime_image', id: `${result.collectorId}/${result.configDigest}` }, 'Observed Docker configuration', 'collector_reported_at_snapshot', runtimeInventoryPage(result.collectorId, result.snapshotId, result.componentId, result.configDigest, result.artifactDigest, result.sourceInventoryDigest, result.sbomId), { configDigest: result.configDigest, observedWorkloadCount: result.observedWorkloadCount, observedAt: result.observedAt });
  edge(host, config, 'contains');
  let root = '', previous = '';
  for (const [index, item] of result.path.entries()) {
    const id = node({ type: 'artifact', id: item.digest }, index === 0 ? 'Selected artifact root' : 'Referenced manifest', 'verified_content_digest_path', artifactProvenancePage(item.digest), { digest: item.digest, mediaType: item.mediaType, sizeBytes: item.sizeBytes });
    if (index === 0) root = id;
    if (previous) edge(previous, id, 'content_ref');
    previous = id;
  }
  edge(previous, config, 'content_ref');
  const component = result.componentId ? node({ type: 'component', id: result.componentId }, 'Selected component', 'selected_component', `/components/${result.componentId}`, { componentId: result.componentId, reachability: 'not_assessed' }) : null;
  for (const row of result.sboms) {
    const id = node({ type: 'sbom', id: row.sbomId }, `${row.format} declaration`, 'declared_in_sbom', sbomArtifactDetailUrl(row.sbomId, result.artifactDigest, row.evidenceId), { artifactDigest: result.artifactDigest, componentCount: row.componentCount, evidenceId: row.evidenceId, ...(result.componentId ? { componentId: result.componentId } : {}), registeredAt: row.registeredAt, queryAt: result.queriedAt });
    edge(id, root, 'describes');
    if (component) edge(component, id, 'declared_in');
  }
  return { schemaVersion: '1', sceneType: 'blast_radius', sceneId: JSON.stringify(['runtime_artifact_query', result.organisationId, result.collectorId, result.snapshotId, result.artifactDigest, result.componentId, result.sbomId ?? null, offset, result.queriedAt]), generatedAt: result.queriedAt, source: 'canonical', scope: { organisationId: result.organisationId }, nodes, edges, clusters: [], summary: { loadedNodeCount: nodes.length, loadedEdgeCount: edges.length, partial: offset > 0 || result.nextOffset !== null, unavailableDomains: ['current_runtime_presence', 'reachability', 'signature_source_test_trust', 'proof_retention', ...(offset > 0 || result.nextOffset !== null ? ['other_sbom_pages'] : [])] } };
}
