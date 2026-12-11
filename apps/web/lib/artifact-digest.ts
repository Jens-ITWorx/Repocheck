const ARTIFACT_DIGEST = /^sha256:[0-9a-f]{64}$/;

export function isArtifactDigest(value: unknown): value is string {
  return typeof value === 'string' && ARTIFACT_DIGEST.exec(value)?.[0] === value;
}

export function artifactProvenancePage(digest: unknown): string | null {
  return isArtifactDigest(digest) ? `/provenance?${new URLSearchParams({ artifactDigest: digest })}` : null;
}

export function artifactRuntimePage(digest: unknown): string | null {
  return isArtifactDigest(digest) ? `/runtime?${new URLSearchParams({ artifactDigest: digest })}` : null;
}

export function artifactSbomCataloguePage(digest: unknown): string | null {
  return isArtifactDigest(digest) ? `/sboms?${new URLSearchParams({ artifactDigest: digest })}` : null;
}

export function artifactReleasePage(digest: unknown): string | null {
  return isArtifactDigest(digest) ? `/releases?${new URLSearchParams({ artifactDigest: digest })}` : null;
}

export function artifactPassportsPage(digest: unknown): string | null {
  return isArtifactDigest(digest) ? `/passports?${new URLSearchParams({ artifactDigest: digest })}` : null;
}

export function readArtifactDigestSearch(params: Pick<URLSearchParams, 'getAll'>) {
  const values = params.getAll('artifactDigest');
  if (values.length === 0) return { artifactDigest: null, invalid: false };
  if (values.length === 1 && isArtifactDigest(values[0])) return { artifactDigest: values[0], invalid: false };
  return { artifactDigest: null, invalid: true };
}
