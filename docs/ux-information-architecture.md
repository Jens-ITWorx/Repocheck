# UX and Information Architecture

## UX goal

Repocheck should feel like a professional engineering control plane: dense enough for real security work, but structured so a user can immediately answer:

- What changed?
- What needs attention?
- Why is this risky?
- Where is the blast radius?
- What can be fixed now?
- Was the fix verified?
- What did the system learn?

Avoid a dashboard made of dozens of decorative KPI cards.

## Global navigation

Keep Overview, Nexus, Projects, Findings and Action queue visible for daily work.
Group other destinations by workflow:

- **Inventory & scans** — Scans, Repository assessments, Collectors and SBOMs.
- **Release & policy** — Policies, Checks, Releases, Security Passports and Provenance.
- **Agents & learning** — Lessons, Agents and Agent Lab.
- **Administration** — Settings and Audit log, with Audit log limited to administrators.

Open at most one group in the sidebar and reveal the current destination's
group on navigation. Keep all permitted destinations searchable in the command
palette. Nested records and actions stay in their corresponding workflows.

## Overview

The opening experience combines a concise operational cockpit with a living Nexus estate surface. The visualizer should immediately establish spatial context, while structured action queues remain readable without entering 3D navigation.

The opening screen is an operational cockpit.

### Security posture header

Show:

- posture score/band
- change since previous period
- projects monitored
- open findings
- immediate items
- overdue items

Do not overemphasize a single score. The score is a navigation aid, not a substitute for findings.

### Requires action

A concise queue:

- immediate risks
- overdue remediation
- expired/expiring exceptions
- failed release gates
- scan ingestion failures

Expired exceptions, blocked pull request gates, failed scans and recently
verified fixes come from one attention read ([browse API](browse-api.md#overview-attention-counts)).
Each card shows its count with a text state (None, Needs attention, Verified,
Stale or Unknown) so state never depends on colour, the source time in UTC
labelled as such, the newest counted records and a link to the related list.
An unknown source shows no number.

### What changed

Show delta since a meaningful baseline:

- new findings
- resolved findings
- regressions
- verified remediations
- escalated risks
- newly affected deployments

### Risk trend

Time-series view with filters for:

- portfolio
- project
- environment
- severity/priority
- finding type

### Project risk list

Columns should prioritize action:

- project
- current risk
- immediate findings
- new findings
- overdue
- last scan
- trend

## Project view

Project header:

- owner
- criticality
- environments
- latest release
- policy state
- last security activity

Tabs:

- Overview
- Findings
- Components
- Assets
- Deployments
- History
- Policies
- Lessons
- Evidence

## Findings Explorer

This is a primary daily-use surface.

Filters:

- priority
- severity
- finding type
- project
- repository
- environment
- component
- CVE/rule
- fix available
- KEV
- age
- state
- new/regressed
- exception status
- owner

Saved views can be added later.

Rows should expose enough information to triage without opening every finding.

## Investigation view

Recommended structure:

### Header

- title / CVE / rule
- finding type
- current state
- risk priority
- severity
- first/last seen
- owner

### Why this matters

Explainable factor list:

- scanner severity
- exploit intelligence
- environment
- exposure
- reachability
- fix availability
- age/SLA

### Exposure / blast radius

Show affected:

- repositories
- artifacts
- deployments
- environments
- component occurrences

### Dependency path

Visual path from application/artifact to affected component.

### Evidence

- scan observations
- report hashes
- SBOM references
- provenance
- policy decisions

### History

Chronological event stream.

### Remediation

- fix version
- previous successful fixes
- recommended actions
- prepare remediation
- verification requirements

### Learning

- related lessons
- candidate lesson opportunity
- recurrence history

## Repocheck Nexus

Nexus is the primary spatial exploration surface.

Signature modes:

- Security Universe
- Runtime Constellation
- Blast Radius
- Remediation Flow
- Learning Convergence
- Security Time Machine

The scene is genuinely three-dimensional, with depth, semantic clusters, controlled camera motion and event-driven animation. It must remain a tool: search, filters, focus, deep links, inspector panels and equivalent structured navigation are mandatory.

Motion communicates system state rather than decoration. Idle motion remains calm; meaningful events can briefly become more expressive.

See [Repocheck Nexus 3D Visualizer Concept](3d-visualizer-concept.md).

## Software Graph / structured topology

The graph/topology should answer specific questions rather than act as eye candy.

Modes:

- dependency path
- vulnerability blast radius
- artifact lineage
- release provenance
- shared vulnerable component
- remediation impact

The graph must support equivalent accessible tabular navigation for users who cannot or do not want to manipulate a graph.

## Remediation Center

Views:

- queued
- in progress
- awaiting verification
- verified
- failed
- human review required

A remediation detail shows:

- target findings
- strategy
- agent/human actor
- branch/PR
- tests
- before/after security delta
- evidence
- verification decision

## Intelligence

Sections:

### Lessons

Browse/search reusable security lessons.

### Candidates

Potential lessons awaiting validation.

### Recurrence

Patterns repeatedly appearing across projects.

### Effectiveness

Show observed changes after lessons became active.

Avoid implying causality without controlled evidence.

## Agents

Show security-oriented performance by context.

Metrics:

- tasks
- findings introduced
- findings resolved
- regressions
- lesson retrievals
- verification pass rate

Comparisons must warn when task populations differ.

## Agent Lab

Controlled experiment UI:

1. Select challenge
2. Select model/harness configurations
3. Configure with/without lessons
4. Run isolated benchmark
5. Compare functional/security outcomes
6. Inspect evidence

## Evidence / Security Passport

Release passport should be presentation-ready:

- release/artifact identity
- source revision
- build identity
- SBOM
- vulnerability gate
- secret gate
- configuration gate
- signature
- provenance
- attestations
- policy decision

Each status links to underlying evidence.

## Demo mode UX

Demo mode should be obvious but not distracting.

Display a persistent label such as:

> Demo dataset — synthetic security data

Actions that would affect infrastructure should be disabled or simulated.

## Visual direction

Desired characteristics:

- premium engineering interface
- genuinely spatial 3D interaction through Repocheck Nexus
- living ambient motion with restrained event-driven cinematic moments
- dark/light theme support
- restrained use of accent color
- clear risk semantics
- readable dense tables
- strong typography hierarchy
- meaningful motion for state transitions and graph exploration
- reduced-motion support
- keyboard-friendly navigation

Avoid:

- neon hacker aesthetic
- excessive gradients
- motion without semantic meaning
- giant score cards with little context
- severity colors as the only information carrier

## Responsive behavior

Desktop is the primary dense analysis surface, but mobile/tablet should support:

- overview
- finding review
- exception expiry
- remediation status
- release decision

Large graph and SBOM exploration may use simplified mobile layouts.

## Accessibility

Target WCAG 2.2 AA where practical.

Important requirements:

- keyboard navigation
- focus visibility
- semantic tables
- non-color severity indicators
- text alternatives for graph information
- reduced motion
- accessible dialogs
- clear error descriptions
