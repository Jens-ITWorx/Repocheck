# Repocheck Nexus — Technical Architecture

## Goal

Build a highly animated, genuinely three-dimensional visualizer without sacrificing:

- application responsiveness
- accessibility
- deterministic security meaning
- data correctness
- maintainability
- performance on realistic security estates

## Recommended stack

### Core rendering

- Three.js
- React Three Fiber
- Drei where it reduces boilerplate without constraining architecture

### UI overlay

- React / Next.js
- standard accessible DOM components for controls, inspector panels and tables

### Animation

Use a combination of:

- render-loop interpolation for scene objects
- timeline/state orchestration for semantic event sequences
- CSS transitions for DOM overlays

Avoid coupling business state directly to individual frame updates.

### Layout/data processing

Use Web Workers for expensive:

- graph layout
- clustering
- edge bundling
- time-series scene diffs
- spatial indexing preparation

## Architectural boundary

The 3D renderer is a **projection of canonical Repocheck data**, not a second data model.

```text
Canonical API model
       |
       v
View-model selector
       |
       v
Scene model
       |
       +--> 3D renderer
       |
       +--> accessible list/table
       |
       +--> inspector
```

This prevents discrepancies between what the graph shows and what the product believes.

## Scene model

A scene snapshot should contain normalized primitives:

```ts
type SceneNode = {
  id: string
  kind: NodeKind
  parentClusterId?: string
  position?: Vec3
  riskBand?: RiskBand
  state: NodeState
  sizeClass: SizeClass
  labels: string[]
  metadataRef: string
}

type SceneEdge = {
  id: string
  source: string
  target: string
  kind: EdgeKind
  state: EdgeState
  direction?: "forward" | "reverse" | "bidirectional"
}
```

The exact implementation may vary, but scene data should remain serializable and testable.

## Stable layout

A security visualizer becomes unusable when objects jump randomly after each refresh.

Requirements:

- deterministic initial seeds
- persisted/stable cluster anchors
- minimal movement for incremental changes
- layout constraints per scene type
- explicit transition from old to new positions

### Global scene

Use hierarchical/clustered force layout with strong anchor constraints.

### Runtime scene

Prefer host-centered orbital/cluster layout rather than generic force simulation.

### Blast radius

Use layered directed layout with 3D depth separation.

### Remediation

Use staged path/corridor layout.

### Learning

Use evidence convergence layout.

Different semantic scenes deserve different layouts.

## Rendering strategy

### Instancing

Use instanced meshes for repeated node classes.

Benefits:

- low draw-call count
- scalable runtime container/component rendering
- predictable GPU cost

### Labels

Do not render thousands of persistent text labels.

Rules:

- labels for selected/hovered/high-priority nodes
- cluster-level labels at distance
- detail labels after zoom
- DOM inspector for precise text

### Edges

Edges can dominate draw calls.

Use:

- batched line geometry
- edge aggregation/bundling
- focus-only animated overlays
- simplified distant edges

### Picking

Use spatial acceleration or optimized raycasting.

Avoid testing every object naively when scenes are large.

## Level of detail

Define visual LOD tiers.

### LOD 0 — Portfolio

Show:

- project/host clusters
- aggregate risk
- high-priority anomalies

### LOD 1 — Project/host

Show:

- repositories/images/containers
- major findings

### LOD 2 — Investigation

Show:

- components
- dependency paths
- evidence relationships

### LOD 3 — Precision

Handled mostly by inspector/table, not by infinitely zooming 3D geometry.

## Adaptive quality

Measure frame timing and dynamically tune:

- particle count
- glow/post-processing
- shadow quality
- antialiasing strategy
- edge animation density
- ambient animation

Quality tiers:

- Ultra
- High
- Balanced
- Reduced

Default should be automatic with optional override.

## Frame-rate targets

Target:

- ~60 FPS on primary supported desktop hardware for typical scenes
- no sustained interaction below ~30 FPS under larger scenes
- responsive DOM even while 3D scene is busy

Do not promise a node count before benchmarks.

Instead maintain benchmark fixtures at representative scales.

Suggested fixtures:

- small: 250 nodes / 500 edges
- medium: 2,000 nodes / 5,000 edges
- large: 10,000 logical nodes with aggregation/LOD

The large view should not render every logical object simultaneously.

## Post-processing

Use carefully.

Potential effects:

- subtle bloom for selected/active energy
- depth fog
- limited ambient occlusion if budget permits

Avoid:

- full-screen heavy blur
- excessive bloom
- chromatic aberration
- constant glitch effects

Security meaning must remain crisp.

## Lighting

Prefer a small controlled lighting rig:

- ambient/environment contribution
- key directional/area light
- optional local emissive materials

Most status energy should come from material/emissive state rather than dozens of dynamic lights.

## Shaders

Custom shaders may be justified for:

- edge energy flow
- anomaly aura
- field/ripple effects
- efficient point clouds

Shader code should be isolated, documented and covered by visual/manual regression tests.

Do not make core usability depend on effects that fail on lower-end hardware.

## Data updates

### Incremental updates

The UI receives changed entities/events.

Pipeline:

```text
API/event
  -> normalized store
  -> scene diff
  -> layout delta
  -> animated transition
```

Avoid full scene teardown.

### Real-time behavior

Real-time does not mean constant websocket animation.

Use live events for meaningful changes such as:

- scan completed
- finding changed
- container discovered
- remediation status
- policy decision

Batch noisy updates.

## Selection state

Selection should live outside the renderer so:

- URL can represent focus
- inspector and scene agree
- browser navigation works
- keyboard search can select nodes
- deep links are possible

Example:

```text
/runtime/hosts/tower?focus=container:abc
/findings/F-123?view=blast-radius
```

## Accessibility architecture

The canvas cannot be the sole semantic UI.

For every scene expose:

- a DOM-backed entity list
- search
- focus controls
- structured inspector
- textual scene summary

Keyboard selection updates the 3D camera just as pointer selection does.

## Mobile/tablet

Full 3D remains possible but should degrade intelligently.

Mobile profile:

- fewer nodes
- cluster-first rendering
- no continuous particles by default
- simplified post-processing
- tap-first interaction
- bottom-sheet inspector

If device capability is insufficient, default to an equivalent 2D structured view with an optional simplified 3D preview.

## Fallback strategy

Fallback conditions may include:

- WebGL unavailable
- repeated renderer crash
- severe performance threshold
- user preference

Fallback must not be an error page.

It becomes:

- spatially simpler 2D topology
- same data
- same filters
- same inspector/actions

## Security

The 3D layer renders potentially hostile metadata such as:

- repository names
- package names
- scanner messages
- external project metadata

Rules:

- never interpret metadata as HTML
- sanitize/escape all DOM labels
- keep shader/material configuration data-controlled, not code-controlled
- no external asset URL loading from scan reports
- bound string lengths
- bound node/edge counts per response
- validate scene schemas server/client side

## Testing

### Unit

- scene view-model selectors
- semantic style mapping
- layout constraints
- scene diffing
- LOD decisions

### Visual regression

Capture deterministic camera states with seeded fixture data.

### Interaction

Test:

- pointer selection
- keyboard selection
- search/focus
- camera reset
- filters
- inspector synchronization
- browser back/forward

### Performance

Automated benchmark scenes should record:

- frame time
- draw calls
- memory
- layout duration
- interaction latency

Track regressions in CI where practical.

### Reduced motion

Dedicated tests verify:

- particles absent
- idle camera disabled
- transitions shortened
- no information lost

## Observability

Client-side telemetry may collect privacy-safe metrics:

- renderer initialization failures
- fallback activation
- average frame-time bucket
- scene size bucket
- layout duration
- WebGL context loss

Do not send sensitive entity names in telemetry unless explicitly safe.

## Initial implementation phases

### Phase A — Prototype

- 3D scene shell
- 100–500 synthetic nodes
- stable camera controls
- selection/inspector
- reduced motion
- runtime constellation proof of concept

### Phase B — Semantic renderer

- node/edge type system
- risk states
- cluster layout
- event animations
- view-model contract

### Phase C — Signature scenes

- Security Universe
- Runtime Constellation
- Blast Radius
- Remediation Flow
- Learning Convergence

### Phase D — Scale

- workers
- instancing
- LOD
- adaptive quality
- benchmark fixtures

### Phase E — Polish

- materials
- lighting
- signature transitions
- deep linking
- time scrubber
- demo narrative

## Definition of done

Nexus is production-ready when:

- all primary scenes are functionally useful without visual effects
- state has deterministic semantic meaning
- typical scenes hit performance targets
- large scenes aggregate gracefully
- reduced-motion mode is complete
- fallback mode is complete
- no security decision is conveyed only by animation/color
- the 3D scene, inspector and canonical API stay synchronized
