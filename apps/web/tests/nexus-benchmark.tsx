import { createRoot } from 'react-dom/client';
import { useEffect, useState } from 'react';
import { createNexusBenchmark } from '@repocheck/nexus/fixtures';
import type { NexusLayout } from '@repocheck/nexus/types';
import { NexusCanvas } from '../components/nexus/canvas';

const scene = createNexusBenchmark('medium');
function Benchmark() {
  const [layout, setLayout] = useState<NexusLayout | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [hidden, setHidden] = useState(false);
  const [failed, setFailed] = useState(false);
  const [computeMilliseconds, setComputeMilliseconds] = useState<number | null>(null);
  useEffect(() => {
    const worker = new Worker('/__nexus-worker.js');
    worker.onmessage = ({ data }) => {
      if (data.error || data.layout?.sceneId !== scene.sceneId) { setFailed(true); return; }
      setLayout(data.layout); setComputeMilliseconds(data.computeMilliseconds);
    };
    worker.onerror = () => setFailed(true);
    worker.postMessage({ jobId: 1, scene });
    return () => worker.terminate();
  }, []);
  return <main data-benchmark-source={scene.source} data-benchmark-nodes={scene.nodes.length}
    data-benchmark-edges={scene.edges.length} data-benchmark-clusters={scene.clusters.length}
    data-benchmark-layout-ms={computeMilliseconds ?? undefined} data-benchmark-selected={selectedId ?? ''}>
    <h1>Synthetic medium Nexus benchmark</h1>
    <button onClick={() => setReducedMotion((value) => !value)}>Toggle reduced motion</button>
    <button onClick={() => setHidden((value) => !value)}>Toggle hidden</button>
    <button onClick={() => setSelectedId(scene.nodes.find((node) => node.kind === 'project')!.id)}>Focus project</button>
    <button onClick={() => setSelectedId(scene.nodes.find((node) => node.kind === 'finding')!.id)}>Focus finding</button>
    <button onClick={() => setSelectedId(null)}>Clear selection</button>
    {failed ? <p data-benchmark-failed>The spatial view is unavailable.</p> : layout ?
      <div style={{ height: 650 }}><NexusCanvas scene={scene} layout={layout} selectedId={selectedId}
        onSelect={setSelectedId} reducedMotion={reducedMotion} hidden={hidden} onFailure={() => setFailed(true)} /></div> : <p>Computing layout…</p>}
  </main>;
}
createRoot(document.getElementById('root')!).render(<Benchmark />);
