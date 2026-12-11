# ADR-0010 — External Repository Assessment Does Not Execute Project Code by Default

Status: **accepted**

## Context

Users may point Repocheck at malicious public repositories.

## Decision

Default assessment clones source into an isolated ephemeral workspace and scans files as data. It does not run package managers, builds, tests, hooks, containers or repository executables.

## Consequences

- significantly reduced RCE risk;
- some build-time findings/reachability cannot be determined;
- any future executable assessment requires a stronger separate sandbox and threat-model review.
