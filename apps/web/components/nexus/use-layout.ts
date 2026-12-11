'use client';

import { useEffect, useState } from 'react';
import type { NexusLayout, NexusScene } from '@repocheck/nexus/types';

interface LayoutState {
  scene: NexusScene | null;
  layout: NexusLayout | null;
  computeMilliseconds: number | null;
  failed: boolean;
}

export function useNexusLayout(scene: NexusScene | null) {
  const [state, setState] = useState<LayoutState>({ scene: null, layout: null, computeMilliseconds: null, failed: false });
  useEffect(() => {
    if (!scene) return;
    let closed = false;
    let worker: Worker | null = null;
    const stop = () => {
      if (closed) return;
      closed = true;
      clearTimeout(timeout);
      worker?.terminate();
      worker = null;
    };
    const finish = (layout: NexusLayout | null, computeMilliseconds: number | null) => {
      if (closed) return;
      stop();
      setState({ scene, layout, computeMilliseconds, failed: layout === null });
    };
    const fail = () => finish(null, null);
    const timeout = setTimeout(fail, 5_000);
    try {
      worker = new Worker(new URL('./layout-worker.ts', import.meta.url), { type: 'module' });
      worker.onmessage = ({ data }) => {
        if (closed || data?.jobId !== 1) return;
        if (data.error || data.layout?.sceneId !== scene.sceneId ||
          !Number.isFinite(data.computeMilliseconds) || data.computeMilliseconds < 0 ||
          !scene.nodes.every((node) => Array.isArray(data.layout.positions?.[node.id]) &&
            data.layout.positions[node.id].length === 3 &&
            data.layout.positions[node.id].every((value: unknown) => typeof value === 'number' && Number.isFinite(value)))) {
          fail();
          return;
        }
        finish(data.layout, data.computeMilliseconds);
      };
      worker.onerror = fail;
      worker.onmessageerror = fail;
      worker.postMessage({ jobId: 1, scene });
    } catch { fail(); }
    return stop;
  }, [scene]);
  if (state.scene === scene) return state;
  // Keep the same canvas mounted while this tenant's refreshed projection is laid out.
  // Newly added entities appear when their worker positions arrive; no stale tenant can reuse a layout.
  const previousLayout = scene && state.scene?.scope.organisationId === scene.scope.organisationId &&
    state.layout?.sceneId === scene.sceneId ? state.layout : null;
  return { scene, layout: previousLayout, computeMilliseconds: null, failed: false };
}
