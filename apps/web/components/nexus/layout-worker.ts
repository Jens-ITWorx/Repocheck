import { layoutSecurityUniverse } from '@repocheck/nexus/layout';
import type { NexusScene } from '@repocheck/nexus/types';

const scope = self as unknown as {
  onmessage: ((event: MessageEvent<{ jobId: number; scene: NexusScene }>) => void) | null;
  postMessage: (value: unknown) => void;
};
scope.onmessage = ({ data }) => {
  try {
    const started = performance.now();
    const layout = layoutSecurityUniverse(data.scene);
    scope.postMessage({ jobId: data.jobId, layout, computeMilliseconds: performance.now() - started });
  } catch {
    scope.postMessage({ jobId: data.jobId, error: 'LAYOUT_UNAVAILABLE' });
  }
};
