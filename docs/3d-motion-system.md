# Repocheck 3D Motion System

## Objective

Motion is a semantic language in Repocheck.

It should communicate:

- activity
- causality
- state change
- urgency
- verification
- relationship
- focus

Motion should not exist merely to make the interface look busy.

## Motion hierarchy

### Level 0 — Static

Used for:

- evidence
- historical objects
- inactive background context
- labels
- settled verified states

### Level 1 — Ambient

Continuous low-amplitude motion:

- slow node breathing
- slight field drift
- subtle edge flow
- low parallax

Purpose: make the system feel alive without demanding attention.

### Level 2 — Interaction

Short response to user actions:

- hover/focus
- selection
- filter application
- camera focus
- panel transitions

Purpose: reinforce control and spatial continuity.

### Level 3 — State event

Meaningful product change:

- new finding
- risk escalation
- container discovered
- exception expired
- remediation stage completed
- policy state changed

Purpose: explain what changed.

### Level 4 — Signature event

Rare, high-value transitions:

- verified remediation
- release security gate passes
- lesson promotion
- major critical-risk arrival

Purpose: create memorable but restrained product moments.

---

## Timing language

Exact values can be tuned during prototyping.

Recommended ranges:

| Motion | Duration |
|---|---:|
| micro response | 80–160 ms |
| control transition | 160–260 ms |
| panel/layout transition | 220–380 ms |
| camera focus | 450–900 ms |
| state reveal | 600–1200 ms |
| signature sequence | 900–1800 ms |
| ambient cycle | 4–20 s |

No routine action should wait for an animation to complete.

## Easing

Use physically plausible easing:

- fast ease-out for direct manipulation
- smoother cubic curves for camera movement
- critically damped spring-like response for object focus
- linear or near-linear movement for continuous data flow

Avoid elastic/bouncy UI motion for security states.

---

## Semantic motion vocabulary

### Pulse

Meaning:

- newly observed activity
- change notification
- active telemetry

Pulse count should be limited.

### Ripple

Meaning:

- propagated impact
- relationship activation

Example: new finding propagates through affected image and deployments.

### Flow

Meaning:

- data/evidence movement
- dependency or remediation path
- agent context transmission

### Convergence

Meaning:

- multiple events forming one abstraction

Primary use: Learning Convergence.

### Collapse

Meaning:

- resolved or removed anomaly

Must only occur after authoritative verification.

### Stabilize

Meaning:

- verified healthy/trusted state

Use reduced motion and lower energy rather than celebratory effects.

### Distortion

Meaning:

- severe local risk

Use sparingly. A critical item may slightly disrupt the surrounding field but should never make text unreadable.

---

## Event animation matrix

| Event | Visual response |
|---|---|
| Scan begins | light flow toward target |
| Scan completes | short settling pulse |
| New finding | anomaly appears + local ripple |
| Risk increases | aura intensifies + relationship pulse |
| Risk decreases | energy subsides |
| Finding resolved | anomaly collapse after verification |
| Finding regresses | historical trail reconnects + warning pulse |
| Container discovered | runtime node materializes |
| Container stops | node drifts outward/dims |
| Image digest changes | old/new image transition |
| Exception expiring | amber periodic emphasis |
| Exception expired | state transition + policy impact ripple |
| Remediation begins | repair path activates |
| Test passes | verification waypoint locks |
| Security rescan passes | finding collapses |
| Security rescan fails | repair path pauses + contained warning |
| Lesson candidate | evidence lines converge |
| Lesson promoted | intelligence node crystallizes |
| Policy blocks release | boundary closes/highlights |
| Release passes | evidence ring completes |

---

## Camera motion

### Rules

- camera never moves automatically during active user drag
- camera animations are cancellable
- user input immediately takes priority
- avoid roll by default
- maintain horizon/orientation cues
- do not place camera inside geometry
- preserve a minimum/maximum distance

### Focus transition

A focus transition consists of:

1. calculate stable target framing
2. reduce unrelated visual energy
3. move camera
4. increase selected-node detail
5. open inspector

These actions overlap to avoid sequential sluggishness.

### Idle drift

Optional and very subtle.

Disable when:

- reduced motion enabled
- object selected
- user recently interacted
- scene performance degrades

---

## Edge animation

Edges are one of the largest sources of visual noise.

Rules:

- inactive edges are quiet
- flow is visible only for meaningful active relationships
- selected path receives stronger directionality
- aggregate/bundle distant edges
- never animate every edge simultaneously

### Edge categories

- source/build lineage
- dependency
- runtime deployment
- finding impact
- remediation
- lesson/agent context
- evidence

Each category may use a distinct dash/particle behavior but should remain visually related.

---

## Particle system

Particles are optional semantic carriers.

Use for:

- ingestion
- active scan flow
- remediation/evidence flow
- lesson context transmission

Do not use as ambient decorative snow.

Performance controls:

- global particle budget
- distance-based reduction
- disable under adaptive-quality pressure
- no particles in reduced-motion mode

---

## Loading states

Avoid generic spinners over the 3D scene.

### Initial estate load

- show stable skeleton anchors
- progressively materialize clusters
- display clear loading status in overlay

### Incremental data

Existing scene remains stable; only new/changed elements transition.

### Layout recalculation

Avoid exploding/reforming the entire graph.

Preserve stable positions and animate minimal deltas.

---

## Audio

No product sounds by default.

If ever offered, they must be:

- opt-in
- subtle
- accessible
- completely disableable

Visual motion must carry all required meaning.

---

## Reduced motion profile

When system/user reduced-motion is active:

- ambient drift off
- particles off
- continuous pulses off
- camera transitions <= 200 ms or instant
- state changes use fades/static outlines
- no parallax
- no large spatial flights

The product remains visually premium through depth, lighting and composition rather than movement.

---

## Motion quality checklist

Before accepting a motion pattern ask:

1. What state or relationship does this communicate?
2. Would a user misinterpret it?
3. Does it compete with a more important event?
4. Is it interruptible?
5. Does it remain usable under load?
6. Is there a reduced-motion equivalent?
7. Does it preserve spatial orientation?
8. Does it unnecessarily delay work?

If there is no good answer to #1, remove the animation.
