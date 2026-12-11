# Repocheck Product Specification

## 1. Product definition

Repocheck is a self-hostable **Software Security Intelligence Platform** for software development and delivery environments.

It ingests raw observations from security scanners, SBOM producers, CI/CD systems, artifact registries and provenance/attestation systems. It then correlates those observations with project and runtime context so teams and AI development agents can make better security decisions.

Repocheck does not replace scanners. It turns scanner output into a durable security operating model.

## 2. Product promise

Repocheck should answer six questions reliably:

1. **What is wrong?**
2. **Where is it present?**
3. **How important is it in our context?**
4. **What is the safest practical remediation?**
5. **Did the remediation actually work?**
6. **How do we avoid introducing the same problem again?**

## 3. Product pillars

### Observe

Build a continuously updated inventory and evidence stream covering:

- organisations
- projects
- repositories
- revisions
- builds
- artifacts
- container images
- environments
- deployments
- components
- scanner observations
- findings
- SBOMs
- provenance
- attestations
- policy decisions

### Understand

Correlate raw observations with engineering context:

- affected component and version
- dependency path
- repository and revision
- build and artifact
- active deployments
- environment classification
- exposure
- fix availability
- recurrence
- age
- previous remediation history

### Prioritize

Calculate an explainable security priority using deterministic inputs such as:

- base severity
- exploitability intelligence
- known-exploited status
- internet exposure
- environment
- asset criticality
- reachability when available
- fix availability
- exception state
- age and SLA status

AI may explain or summarize a decision but must not silently invent the authoritative risk score.

### Remediate

Support a controlled remediation lifecycle:

```text
Detected
  -> Triaged
  -> Fix planned
  -> Remediation prepared
  -> Validation
  -> Verified
  -> Resolved
```

Alternative states include:

- accepted risk
- not affected
- false positive
- suppressed

A remediation is only considered verified when a fresh, attributable scan confirms the target issue is resolved and no prohibited regression was introduced.

### Learn

Convert repeated and successfully resolved problems into reusable security lessons.

A lesson may contain:

- normalized pattern
- root cause
- preferred remediation
- applicable technologies
- scope
- exceptions
- recurrence count
- successful-fix count
- confidence
- effectiveness metrics
- links to supporting evidence

Lessons are retrieved before relevant development tasks and supplied as contextual guidance to coding agents.

### Prove

Maintain durable security evidence for releases and artifacts:

- scan result
- SBOM
- policy decision
- remediation evidence
- attestation
- provenance
- signature verification
- release security passport

## 4. Primary users

### Developer / engineer

Needs actionable findings and clear remediation guidance without scanner noise.

### Security-minded platform owner

Needs portfolio-wide risk visibility, policy controls and historical evidence.

### AI coding agent / harness

Needs relevant, scoped preventive context and APIs for querying security state and verifying work.

### Reviewer / recruiter in demo mode

Needs a safe, realistic demonstration of DevSecOps design without exposing private infrastructure.

## 5. Key workflows

### A. Scan ingestion

1. CI runner performs a scan.
2. Repocheck receives report plus metadata.
3. Raw report is hashed and stored.
4. Adapter creates normalized observations.
5. Deduplication/correlation updates canonical findings.
6. Risk and policy engines re-evaluate affected assets.
7. Event history records the change.

### B. Scan comparison

For any pair of scans, Repocheck classifies findings as:

- new
- resolved
- regressed
- unchanged
- changed in severity/context

### C. Investigation

An engineer opens a finding and sees:

- vulnerability or rule metadata
- risk explanation
- affected assets
- dependency path
- current deployments
- history
- fix availability
- related findings
- previous successful remediations
- relevant security lessons

### D. AI-assisted remediation

1. User or automation requests remediation preparation.
2. Repocheck assembles repository context, finding evidence, dependency information and relevant lessons.
3. An external coding agent prepares a patch.
4. Existing tests and security checks run.
5. Trivy or another independent scanner rescans.
6. Repocheck records before/after evidence.
7. Finding state changes only when policy permits.

### E. Learning loop

1. Finding is resolved.
2. Root-cause classifier proposes a candidate pattern.
3. Repeated evidence raises confidence.
4. Validated remediation becomes a candidate lesson.
5. Lesson is reviewed or auto-promoted according to policy.
6. Future matching tasks retrieve it.
7. Recurrence and prevention effectiveness are measured.

### F. Release decision

A release policy evaluates:

- new critical findings
- known exploited vulnerabilities
- secrets
- expired exceptions
- SBOM presence
- required provenance
- artifact signature
- required attestations

The result is an explainable pass/warn/block decision with evidence.

## 6. Core product modules

1. Security Overview
2. **Repocheck Nexus — Living 3D Security Intelligence**
3. Project & Asset Inventory
4. Findings Explorer
5. Investigation & Blast Radius
6. Scan History & Diff
7. SBOM / Component Intelligence
8. Risk Engine
9. Remediation Center
10. Policy & Release Gates
11. Exceptions / VEX
12. Security Learning Engine
13. Agent Intelligence
14. Agent Security Lab
15. Evidence / Provenance
16. Reporting
17. External Repository Assessment
18. Runtime Estate & Collectors
19. Integrations
20. Portfolio Demo Mode

## 7. Repocheck Nexus

Nexus is the three-dimensional interaction layer of Repocheck. It is part of the functional product, not a decorative landing-page effect.

Nexus must provide:

- Security Universe for global estate orientation
- Runtime Constellation for Docker/Unraid workloads
- 3D Blast Radius for impact analysis
- Remediation Flow for verified repair activity
- Learning Convergence for security lessons and agent feedback
- temporal exploration / Security Time Machine
- precise 2D inspectors, controls and table alternatives
- reduced-motion and non-WebGL fallbacks
- adaptive quality and level-of-detail for large estates

Motion has semantic meaning: observation, propagation, risk, repair, verification and learning must use a consistent motion vocabulary.

Canonical API data remains authoritative; Nexus is a synchronized visual projection of that data.

See:

- [3D visualizer concept](3d-visualizer-concept.md)
- [3D motion system](3d-motion-system.md)
- [3D technical architecture](3d-technical-architecture.md)
- [visual design language](visual-design-language.md)

## 8. Portfolio/demo mode

Demo mode must be a separate dataset boundary, not merely filtered production data.

It should include synthetic but realistic:

- repositories
- vulnerabilities
- dependency graphs
- builds
- deployments
- findings
- remediation history
- lessons
- agent runs
- policy decisions
- attestations

No real hostnames, secrets, repository URLs or infrastructure identifiers should leak into the demo dataset.

## 9. Non-goals for v1

Repocheck is not intended to become:

- SIEM
- EDR/antivirus
- full SOC platform
- pentesting suite
- generic ticketing system
- full GRC suite
- cloud CSPM replacement

Integrations with those categories may be added later.

## 10. v1 acceptance criteria

V1 is successful when it can:

- ingest and persist Trivy findings
- compare scans over time
- show portfolio and project security posture
- explain risk prioritization
- trace findings to components and artifacts
- manage finding lifecycle and exceptions
- prepare and verify a remediation workflow
- derive and retrieve reusable security lessons
- expose stable APIs for external agents
- enforce CI/release policies
- generate a security passport for a release
- assess a public external Git repository without executing untrusted project code
- discover and assess selected/running Docker image digests through a bounded host collector
- run a sanitized public demo dataset
- provide a functional, performant Nexus 3D experience with Runtime, Blast Radius and global estate scenes
- preserve full usability through reduced-motion and structured fallback views
