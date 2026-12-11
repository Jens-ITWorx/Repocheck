'use client';

import dynamic from 'next/dynamic';
import { Component, type ReactNode } from 'react';
import type { NexusCanvas } from './canvas';
import type { ComponentProps } from 'react';

const Canvas = dynamic(() => import('./canvas').then((module) => module.NexusCanvas), {
  ssr: false,
  loading: () => <p className="muted" role="status">Preparing the spatial view…</p>,
});

class CanvasBoundary extends Component<{ children: ReactNode; onFailure: () => void }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidCatch() { this.props.onFailure(); }
  render() { return this.state.failed ? null : this.props.children; }
}

export function NexusViewport(props: ComponentProps<typeof NexusCanvas>) {
  return <CanvasBoundary onFailure={props.onFailure}><Canvas {...props} /></CanvasBoundary>;
}
