export interface DemoRuntimePlaceholder {
  host: string;
  workloads: string[];
}

export interface DemoMetadata {
  version: "demo-v1";
  definitionDigest: string;
  organisationId: string;
  source: "synthetic_placeholder";
  observed: false;
  runtimePlaceholders: DemoRuntimePlaceholder[];
}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const METADATA_KEYS = [
  "version",
  "definitionDigest",
  "organisationId",
  "source",
  "observed",
  "runtimePlaceholders",
] as const;
const PLACEHOLDER_KEYS = ["host", "workloads"] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === expected.length && expected.every((key) => Object.hasOwn(value, key));
}

function isBoundedName(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 80 &&
    value.trim() === value &&
    !/[\u0000-\u001f\u007f]/.test(value)
  );
}

/** Validates the exact public demo contract before any payload content is rendered. */
export function validateDemoMetadata(
  value: unknown,
  expectedOrganisationId: string,
): DemoMetadata | null {
  if (!UUID_PATTERN.test(expectedOrganisationId) || !isRecord(value)) return null;
  if (!hasExactKeys(value, METADATA_KEYS)) return null;
  if (
    value.version !== "demo-v1" ||
    typeof value.definitionDigest !== "string" ||
    !DIGEST_PATTERN.test(value.definitionDigest) ||
    value.organisationId !== expectedOrganisationId ||
    value.source !== "synthetic_placeholder" ||
    value.observed !== false ||
    !Array.isArray(value.runtimePlaceholders) ||
    value.runtimePlaceholders.length > 10
  ) {
    return null;
  }

  const runtimePlaceholders: DemoRuntimePlaceholder[] = [];
  for (const candidate of value.runtimePlaceholders) {
    if (!isRecord(candidate) || !hasExactKeys(candidate, PLACEHOLDER_KEYS)) return null;
    if (
      !isBoundedName(candidate.host) ||
      !Array.isArray(candidate.workloads) ||
      candidate.workloads.length > 20
    ) {
      return null;
    }

    const workloads: string[] = [];
    for (const workload of candidate.workloads) {
      if (!isBoundedName(workload)) return null;
      workloads.push(workload);
    }
    runtimePlaceholders.push({ host: candidate.host, workloads });
  }

  return {
    version: "demo-v1",
    definitionDigest: value.definitionDigest,
    organisationId: value.organisationId,
    source: "synthetic_placeholder",
    observed: false,
    runtimePlaceholders,
  };
}
