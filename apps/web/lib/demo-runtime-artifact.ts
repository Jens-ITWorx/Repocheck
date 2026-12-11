import { runtimeManifestDigest } from './runtime-artifact-links.ts';

const CONFIG_NAMES = ['atlas-before', 'atlas-after', 'telemetry', 'beacon', 'forge-shared'] as const;
const OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json';
const OCI_INDEX = 'application/vnd.oci.image.index.v1+json';
const encoder = new TextEncoder();
export const DEMO_SHARED_RUNTIME_CONFIG = 'sha256:fe3515fbace7197c77018473bbbdb6f71c472e07e204dc5051b753e6c2222f3d';

/** The seed uses synthetic identifiers. The example binds their digests without supplying config bytes. */
export async function demoRuntimeArtifactExample(configDigest: string) {
  let configSize: number | null = null;
  for (const name of CONFIG_NAMES) {
    const preimage = encoder.encode(`canonical-estate-v1:config:${name}`);
    if (await runtimeManifestDigest(preimage) === configDigest) {
      configSize = preimage.byteLength;
      break;
    }
  }
  if (configSize === null) return null;
  const leaf = encoder.encode(JSON.stringify({
    schemaVersion: 2, mediaType: OCI_MANIFEST,
    config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: configDigest, size: configSize },
    layers: [],
  }));
  const manifestDigest = await runtimeManifestDigest(leaf);
  if (!manifestDigest) return null;
  const index = encoder.encode(JSON.stringify({
    schemaVersion: 2, mediaType: OCI_INDEX,
    manifests: [{ mediaType: OCI_MANIFEST, digest: manifestDigest, size: leaf.byteLength }],
  }));
  const artifactDigest = await runtimeManifestDigest(index);
  if (!artifactDigest) return null;
  return {
    artifactDigest,
    files: [{ name: 'demo-index.json', bytes: index }, { name: 'demo-manifest.json', bytes: leaf }],
  };
}
