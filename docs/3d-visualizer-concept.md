# Repocheck Nexus — 3D Visualizer Concept

## Product role

**Repocheck Nexus** is the signature three-dimensional interaction layer of Repocheck.

It is not a decorative graph and not a replacement for precise tables. Nexus turns the software estate, security relationships, runtime exposure, remediation activity and learned intelligence into a spatial system that users can explore, interrogate and understand.

The visual language should make Repocheck feel alive:

- infrastructure exists in space
- relationships carry visible flow
- new findings disturb the system
- remediation visibly repairs the system
- learned knowledge becomes a durable part of the fabric
- runtime assets continuously pulse with current state

The intended impression is a **living security control plane**, not a game and not a generic force-directed graph.

## Core principle

> 3D provides orientation, relationships, scale and narrative.\
> 2D overlays provide precision, controls, evidence and actions.

Every 3D view must therefore remain connected to structured detail panels and equivalent non-3D views.

---

## 1. Spatial grammar

Nexus uses a consistent visual grammar so users learn what objects mean.

### Entity classes

| Entity | Spatial representation |
|---|---|
| Project | large anchor cluster |
| Repository | structured satellite node |
| Revision/build | temporal chain or lane |
| Artifact/image | dense material node |
| Runtime host | large host core |
| Container/deployment | orbiting runtime node |
| Component | small dependency node |
| Finding | anomaly/risk node |
| Policy | boundary / field |
| Remediation | active repair path |
| Lesson | persistent intelligence node |
| Agent | transient actor node |
| Evidence | linked proof object |

Shapes must remain distinct enough that meaning is not dependent on color.

### Semantic scale

Object scale expresses structural importance, not severity alone.

Examples:

- hosts/projects are large anchors
- artifacts/repositories are medium structural objects
- findings/components are smaller objects
- selected objects temporarily gain visual prominence without changing semantic scale

### Color semantics

Use a restrained palette.

- neutral/steel: normal infrastructure
- cyan/blue: active flow / observed telemetry
- violet: intelligence / lessons / agent context
- amber: warning / elevated risk
- red/crimson: immediate/critical risk
- green/emerald: verified / resolved / trusted evidence

Severity must also be conveyed through shape, pulse and labels.

---

## 2. Global scene — Security Universe

The primary Overview experience is a 3D scene representing the monitored software estate.

### Composition

The estate is organized into meaningful spatial domains:

```text
             Intelligence / Lessons
                      ↑
                      |
  Remediation  ←  Security Core  →  Findings
                      |
                      ↓
      Source / Artifacts / Runtime Estate
```

This is conceptual organization rather than a literal fixed axis.

The layout engine should favor:

- stable placement over random movement
- cluster cohesion
- visible paths between source and runtime
- enough depth to create parallax
- predictable return positions after filtering

### Idle state

The scene should be calm but visibly alive:

- subtle node drift
- low-amplitude breathing
- slow particle/flow movement on active edges
- slight camera parallax
- occasional telemetry pulses
- gentle depth fog

No element should constantly demand attention.

### New security event

A newly observed finding:

1. appears at its affected object
2. expands as a short pulse
3. emits a ripple through directly related nodes
4. activates the relevant risk path
5. settles into the normal scene state

The animation should explain *where the finding came from and what it affects*.

---

## 3. Runtime Constellation

Runtime is one of Nexus's strongest views.

### Host representation

Each Docker/Unraid host is a spatial anchor.

Around it:

- running containers orbit near the host
- stopped containers sit farther away / dimmed
- image digests sit as shared inner nodes
- multiple containers connected to one digest visually converge
- networks/exposed ports can optionally appear as outer boundary links

Example:

```text
                   container
                      o
                    /
          o---- image digest ----o
       container      |        container
                      |
                 [ TOWER ]
```

In 3D these are layered in depth, not drawn as a flat diagram.

### Runtime risk

Findings alter the runtime field:

- low: faint anomaly
- high: stronger pulse
- immediate: concentrated distortion/aura

Running production exposure increases visual intensity.

Unused local images can remain visually subdued.

### Selection

Selecting a container:

- camera moves into a closer inspection angle
- unrelated objects fade but remain spatially present
- linked image, components and findings brighten
- right-side inspector opens
- breadcrumb/focus control provides a deterministic route back

---

## 4. Blast Radius Scene

The Blast Radius scene answers:

> What does this finding actually affect?

### Entry

User selects a finding.

The scene transitions from general estate view to a focused topology:

```text
Finding
  ↓
Component
  ↓
Artifact/Image
  ↓
Container/Deployment
  ↓
Environment
  ↓
Exposure
```

### Animation

Relationships reveal progressively from the finding outward.

Use:

- flowing edge traces
- expanding rings
- depth expansion
- staged cluster reveal

The user should immediately perceive whether the issue affects:

- one unused artifact
- one internal deployment
- many production instances
- multiple projects and shared components

### Impact layers

Optional toggles:

- source
- build
- artifact
- runtime
- network/exposure
- remediation history

---

## 5. Remediation Flow Scene

A remediation should look like a controlled repair operation.

### States

```text
Finding
  → Context assembled
  → Agent/human remediation
  → Branch/PR
  → Tests
  → Security rescan
  → Policy evaluation
  → Verified resolution
```

### Visual behavior

- target finding remains fixed as origin
- a repair path forms toward the source artifact/repository
- validation stages illuminate sequentially
- successful stages leave stable verified markers
- failed stages emit a contained warning pulse
- successful rescan causes the original anomaly to collapse
- the resolved edge changes into a quiet historical trail

The scene must never imply success before evidence confirms it.

---

## 6. Learning Convergence Scene

This is a signature differentiator.

### Purpose

Show how repeated security failures become reusable preventive knowledge.

### Visual narrative

Multiple historical findings with the same normalized root cause appear as separate events.

Their evidence paths converge toward a candidate lesson.

After validation:

- the candidate condenses into a durable intelligence node
- the node moves into the active knowledge layer
- future agent tasks can show a violet context path from that lesson to the task

Conceptually:

```text
finding ─┐
finding ─┼─> candidate lesson ─> validated lesson
finding ─┘                         |
                                   └─> future agent context
```

### Effectiveness

When viewing a lesson:

- historical recurrence appears behind the lesson
- later uses appear ahead of it
- prevented/avoided recurrence should be shown only where evidence permits
- production correlations must not be presented as causal proof

---

## 7. External Assessment Scene

External repositories should appear outside the owned estate boundary.

### Spatial model

- owned assets live in the primary estate
- tracked third-party projects live in an adjacent external constellation
- one-off assessments appear as temporary isolated systems

This immediately communicates ownership and remediation responsibility.

A user can visually compare:

- external source
- its dependencies
- findings
- whether the same components appear inside the local runtime estate

---

## 8. Time and history

Nexus should support temporal exploration.

### Time scrubber

Allow moving through:

- scan snapshots
- release history
- runtime changes
- risk changes
- remediation lifecycle

Moving through time animates differences rather than fully rebuilding the scene.

Examples:

- a vulnerable image appears
- an upstream update arrives
- containers migrate to the fixed digest
- risk field subsides

This creates a powerful "security time machine".

---

## 9. Interaction model

### Primary interactions

- orbit/pan/zoom
- click/tap to select
- double click/focus command to isolate
- search and jump
- filters
- focus breadcrumbs
- reset camera
- fit selection
- timeline scrub

### Camera behavior

Camera movement must be:

- smooth
- predictable
- interruptible
- bounded
- not cinematic to the point of slowing work

Never force long unskippable camera flights.

### Focus mode

On selection:

1. preserve the user's orientation
2. ease camera toward the object
3. fade irrelevant depth
4. emphasize direct relationships
5. open structured details

### Navigation memory

Returning from a focused investigation should restore the previous view/camera where possible.

---

## 10. 2D control surface

Nexus always has a precise overlay layer.

Recommended overlay regions:

### Top
- global search
- scope/environment selector
- time/risk filters

### Left
- scene mode
- cluster/layer toggles
- legend

### Right
- selected-object inspector
- actions
- evidence
- remediation
- policy/risk explanation

### Bottom
- time scrubber / activity stream when relevant

On smaller screens these surfaces become drawers/sheets.

---

## 11. Signature events

Certain events can justify more expressive motion.

### Critical newly exploited vulnerability

- contained scene-wide pulse
- affected constellation highlights
- risk path activates
- action surface appears

### Verified remediation

- repair flow completes
- finding collapses/dims
- related runtime nodes stabilize
- verified evidence marker remains

### Release passes security gate

- evidence ring closes around release artifact
- passport state becomes verified
- brief restrained confirmation animation

### New lesson promoted

- converging evidence crystallizes into intelligence node

These effects should remain short and never obstruct normal operation.

---

## 12. Density and clustering

Large environments require aggressive visual organization.

Strategies:

- semantic clustering
- level-of-detail
- edge bundling
- aggregate nodes at distance
- reveal details on focus
- viewport/frustum culling
- hidden-label thresholds
- user-selectable layers

Example:

At global zoom:

> Tower — 42 running containers — 3 immediate risks

On focus:

> individual containers and image digests

On deeper focus:

> component/finding relationships

---

## 13. Accessibility

3D cannot be the only way to access data.

Every scene must offer:

- keyboard-accessible search/focus
- structured list/table alternative
- inspector with semantic HTML
- clear textual risk explanations
- non-color state indicators
- reduced-motion mode
- pause ambient motion control where appropriate

### Reduced motion

When enabled:

- disable automatic camera drift
- replace pulses with static highlights
- remove continuous particle flow
- shorten camera transitions
- avoid large zoom flights

The information hierarchy must remain intact.

---

## 14. Performance principles

The target is a premium experience that stays responsive.

Rules:

- no DOM node per graph object
- use GPU instancing for repeated geometry
- aggregate at distance
- cap particles dynamically
- adaptive quality based on frame timing
- avoid expensive post-processing by default
- suspend animation when tab is hidden
- render on demand for static states where possible
- use workers for expensive layout/data transforms

The design is only successful if it remains smooth on realistic portfolio data.

---

## 15. Visual identity

Nexus should evoke:

- precision instruments
- orbital systems
- distributed intelligence
- security telemetry
- material depth

Avoid:

- cyberpunk hacker clichés
- Matrix-style text rain
- excessive neon
- random floating particles
- lens flare for decoration
- arcade/game HUD language

The product is futuristic, but still credible as an engineering platform.

---

## 16. Naming

Recommended internal/product terminology:

- **Repocheck Nexus** — overall 3D visualizer
- **Security Universe** — global estate view
- **Runtime Constellation** — Docker/runtime view
- **Blast Radius** — impact view
- **Remediation Flow** — repair/verification view
- **Learning Convergence** — lesson creation/effect view
- **Security Time Machine** — temporal exploration

These names may be refined during brand design, but the functional distinctions should remain.

---

## 17. Success criteria

Nexus is successful when:

- a first-time viewer immediately perceives that Repocheck is different
- a user can understand relationships faster than from tables alone
- the 3D interaction remains usable after the novelty wears off
- large environments remain legible
- motion communicates real state
- visual effects never imply unsupported security conclusions
- keyboard/reduced-motion users retain full access
- the 3D layer and the structured data views always agree
