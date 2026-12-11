import type { NexusEntityRef, NexusEntityType, NexusFocus, NexusScene } from "./types.ts";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ENTITY_TYPES: readonly NexusEntityType[] = [
  "organisation",
  "project",
  "repository",
  "finding",
  "collector", "runtime_host", "runtime_image", "runtime_workload",
  "artifact", "component", "sbom",
  "remediation", "scan", "lesson_version", "lesson_candidate", "agent_task",
];

function isEntityType(value: string): value is NexusEntityType {
  return ENTITY_TYPES.includes(value as NexusEntityType);
}

function isCanonicalUuid(value: string): boolean {
  return value.length === 36 && UUID_PATTERN.test(value);
}

function validateRef(ref: NexusEntityRef): void {
  if (
    !ref ||
    typeof ref !== "object" ||
    !isEntityType(ref.type) ||
    typeof ref.id !== "string" ||
    !validIdentity(ref.type, ref.id)
  ) {
    throw new TypeError("Nexus entity references require a supported type and canonical identity.");
  }
}

function validIdentity(type: NexusEntityType, id: string): boolean {
  if (type === "artifact") return id.length === 71 && /^sha256:[0-9a-f]{64}$/.test(id);
  if (type === "runtime_image") {
    const parts = id.split("/");
    return parts.length === 2 && isCanonicalUuid(parts[0]!) && parts[1]!.length === 71 && /^sha256:[0-9a-f]{64}$/.test(parts[1]!);
  }
  if (type === "runtime_workload") {
    const parts = id.split("/");
    return parts.length === 2 && isCanonicalUuid(parts[0]!) && parts[1]!.length === 64 && /^[0-9a-f]{64}$/.test(parts[1]!);
  }
  return isCanonicalUuid(id);
}

/** Parse the exact URL focus value. Invalid focus never becomes a fallback selection. */
export function parseNexusFocus(value: string | null): NexusFocus {
  if (value === null) return { requested: null, invalid: false };
  if (typeof value !== "string" || value.length > 160) {
    return { requested: null, invalid: true };
  }

  const separator = value.indexOf(":");
  if (separator <= 0) {
    return { requested: null, invalid: true };
  }

  const type = value.slice(0, separator);
  const id = value.slice(separator + 1);
  if (!isEntityType(type) || !validIdentity(type, id)) {
    return { requested: null, invalid: true };
  }

  return { requested: { type, id }, invalid: false };
}

/** Return the URL query value without dropping either half of the canonical reference. */
export function nexusFocus(ref: NexusEntityRef): string {
  validateRef(ref);
  return `${ref.type}:${ref.id}`;
}

/** Produce a node ID whose namespace includes the entity type and canonical identity. */
export function nexusNodeId(ref: NexusEntityRef): string {
  validateRef(ref);
  return `node:${ref.type}:${ref.id}`;
}

/** Resolve only the requested typed ID; missing, invalid, and foreign refs stay unselected. */
export function findFocusedNode(
  scene: NexusScene,
  focus: string | null,
): NexusScene["nodes"][number] | null {
  const parsed = parseNexusFocus(focus);
  if (!parsed.requested) return null;

  const expectedId = nexusNodeId(parsed.requested);
  return (
    scene.nodes.find(
      (node) =>
        node.id === expectedId &&
        node.entityRef.type === parsed.requested?.type &&
        node.entityRef.id === parsed.requested?.id,
    ) ?? null
  );
}
