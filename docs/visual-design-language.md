# Repocheck Visual Design Language

## Design objective

Repocheck should look and feel more advanced than a conventional security dashboard while remaining credible as a professional engineering platform.

The visual identity is:

> **Precision engineering meets living intelligence.**

The interface should feel:

- spatial
- responsive
- deep
- controlled
- technical
- premium
- alive

It should not feel:

- noisy
- gamified
- cyberpunk for its own sake
- template-driven
- card-heavy

## Surface hierarchy

Use a restrained hierarchy:

### Canvas / environment

The Nexus 3D scene provides spatial context.

### Control surfaces

Semi-opaque structured panels for:

- filters
- inspectors
- actions
- evidence
- timelines

### Precision surfaces

High-contrast, calm areas for:

- tables
- code/package identifiers
- policy explanations
- audit evidence

Do not put every metric in its own floating glass card.

## Depth

Depth is a product language, not decoration.

Use:

- actual 3D depth inside Nexus
- restrained elevation for DOM surfaces
- foreground/background contrast
- subtle blur only where needed for legibility over the scene

Avoid stacking many translucent panels.

## Typography

Requirements:

- strong technical readability
- clear numeric alignment
- compact but breathable tables
- distinct display/header style without sacrificing legibility

Use tabular numerals for security metrics where appropriate.

Identifiers such as:

- SHA
- package versions
- CVE
- image digests

should use a readable monospace style.

## Color system

The main interface should be largely neutral so security semantics retain impact.

Suggested semantic families:

- base: graphite / slate / midnight
- intelligence: violet
- active telemetry: cyan/blue
- verified: emerald
- warning: amber
- immediate risk: crimson/red

Rules:

- do not paint entire screens red for critical states
- reserve strong saturation for local attention
- ensure text contrast independently from glow
- use icon/shape/text labels in addition to color

## Glow

Glow is allowed only for:

- active selection
- meaningful energy/flow
- severe anomalies
- verified signature moment

Avoid permanent glow around every component.

## Icons

Use a consistent geometric icon family.

Important object classes should also have recognizable 3D silhouettes.

Examples:

- project cluster
- repository
- image
- container
- finding
- lesson
- evidence

## Animation relationship

Visual styling and motion are intentionally coupled.

A quiet neutral object becomes active through:

- emissive increase
- pulse
- edge flow
- focus depth

Do not duplicate state with unnecessary flashing UI badges.

## Panels

Inspector panels should:

- be anchored to a consistent edge
- maintain stable width at desktop
- expose progressive sections
- keep primary action visible
- avoid nested card-inside-card layouts

Use separators, spacing and typography before adding more surfaces.

## Data density

Repocheck is a serious security tool.

Dense tables are acceptable when:

- columns are purposeful
- hierarchy is clear
- filters are powerful
- row emphasis is semantic

Do not oversimplify security information merely to preserve whitespace.

## Empty states

Empty states should reinforce product identity without being decorative.

Examples:

### No immediate risks

Show a stable, calm constellation with:

> No immediate risks in the current scope.

### No runtime collector

Show the runtime estate as an unconnected anchor and explain how a collector establishes inventory.

### No lesson evidence

Explain that lessons appear only after sufficient validated remediation history.

## Loading

Loading should preserve spatial context.

Examples:

- clusters materialize progressively
- inspector uses structured skeleton lines
- avoid full-screen blocking spinners

## Error states

Errors should be precise:

- what failed
- what data is stale
- whether current evidence remains valid
- next recovery action

A visualizer connection failure must not hide access to tables/findings.

## Product signature

The visual language should create a recognizable sequence:

1. dark calm space
2. living constellations
3. focused semantic energy
4. precise inspector/evidence
5. smooth return to global context

This duality — immersive visualization plus precise engineering control — is the core Repocheck identity.
