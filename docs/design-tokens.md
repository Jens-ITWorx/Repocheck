# Repocheck Design Tokens

## Purpose

This document defines semantic design tokens. Exact final hex values/typefaces may be tuned during visual prototyping, but code should depend on semantic tokens rather than scattered literals.

## Color layers

### Neutral surfaces

- `--vw-bg-canvas`
- `--vw-bg-surface-1`
- `--vw-bg-surface-2`
- `--vw-bg-elevated`
- `--vw-border-subtle`
- `--vw-border-strong`

### Text

- `--vw-text-primary`
- `--vw-text-secondary`
- `--vw-text-muted`
- `--vw-text-inverse`

### Semantic security

- `--vw-risk-low`
- `--vw-risk-moderate`
- `--vw-risk-high`
- `--vw-risk-severe`
- `--vw-risk-immediate`
- `--vw-state-verified`
- `--vw-state-warning`
- `--vw-state-stale`
- `--vw-state-offline`

### System/flow

- `--vw-flow-telemetry`
- `--vw-flow-intelligence`
- `--vw-flow-remediation`
- `--vw-flow-evidence`

Color is never the only state carrier.

## Initial palette direction

Not final implementation values, but target families:

- canvas: deep graphite/midnight
- surfaces: cool neutral slate
- telemetry: restrained cyan
- intelligence: violet
- verified: emerald
- warning: amber
- immediate: crimson

Avoid saturated neon as default.

## Typography tokens

Families:

- `--vw-font-ui`: clean high-legibility sans
- `--vw-font-mono`: technical identifiers

Scale:

- display
- h1
- h2
- h3
- body
- body-small
- label
- caption
- code

Use tabular numerals for:

- risk scores;
- counts;
- timestamps where useful;
- performance metrics.

## Spacing

Base 4px system.

Semantic scale:

- 1: 4
- 2: 8
- 3: 12
- 4: 16
- 5: 20
- 6: 24
- 8: 32
- 10: 40
- 12: 48
- 16: 64

Dense security tables may use smaller vertical rhythm but never below usable touch/accessibility constraints in touch layouts.

## Radius

Use square edges for panels and overlays and a 2px radius for compact controls.
Reserve rounded forms for status markers and graphics whose shape carries meaning.

## Elevation

Elevation is contextual:

- level 0 canvas
- level 1 standard panel
- level 2 floating inspector/dropdown
- level 3 modal/critical overlay

Prefer border/contrast over large shadows.

## Glass/transparency

Allowed when a panel overlays Nexus.

Rules:

- sufficient contrast independent of backdrop;
- limited blur;
- no nested glass-on-glass;
- precision tables may switch to more opaque surface.

## Glow tokens

- selection glow
- telemetry glow
- intelligence glow
- immediate-risk glow
- verified signature glow

Glow intensity is capped and disabled/reduced in reduced visual quality modes.

## 3D material tokens

Semantic material classes:

- infrastructure-neutral
- source-neutral
- runtime-active
- finding-anomaly
- finding-immediate
- intelligence-lesson
- remediation-active
- evidence-verified
- historical-muted

Renderer maps these to material parameters based on quality tier.

## Node shape tokens

Shape/silhouette should help distinguish:

- host anchor
- project cluster
- repository
- image/artifact
- runtime workload
- component
- finding
- lesson
- evidence

Exact meshes are a design deliverable but semantic kind must remain stable.

## Motion tokens

### Durations

- `motion-micro`: 120 ms
- `motion-control`: 220 ms
- `motion-panel`: 320 ms
- `motion-camera-short`: 500 ms
- `motion-camera-focus`: 750 ms
- `motion-event`: 900 ms
- `motion-signature`: 1400 ms

### Ambient

- breathe: 6–12 s
- telemetry drift: 4–10 s
- camera idle: 12–20 s

Reduced motion overrides all ambient values to static.

## Easing tokens

- direct: fast ease-out
- panel: smooth cubic
- camera: critically damped/smooth cubic
- continuous flow: linear

No elastic bounce for security state.

## Icon tokens

Semantic icons:

- vulnerability
- secret
- misconfiguration
- license
- repository
- image
- container
- host
- policy
- exception
- remediation
- lesson
- evidence
- agent
- release

Icons must have text/tooltip labels where meaning is not obvious.

## Chart tokens

Charts share semantic risk colors but do not overuse gradients.

Use neutral series colors for non-risk categories.

## Focus

Visible focus ring token must work on all surfaces including translucent overlays.

Do not remove browser focus without replacement.

## Reduced visual mode

In Reduced:

- no glow except selection;
- no particles;
- opaque-enough panels;
- static semantic node materials;
- simplified shadows/post-processing.

## Theme

Dark is signature/default design target.

Light theme remains supported for structured UI; Nexus may use a purpose-built light environment rather than merely inverting colors.

## Implementation rule

Application components must consume semantic tokens.

Hardcoded visual literals in feature code require justification.

This allows future brand refinement without rewriting scene/business logic.
