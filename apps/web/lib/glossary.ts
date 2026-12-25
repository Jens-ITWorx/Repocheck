// Help and glossary content. Risk band ranges mirror the fixed Risk v1 bands
// in apps/api/src/repocheck_api/risk/core.py (see docs/risk-v1.md); a test
// reads that file so the two cannot drift apart. This module explains the
// server's model; it never computes or overrides a band.

export type RiskBandKey = 'low' | 'moderate' | 'high' | 'severe' | 'immediate';

export interface RiskBandDefinition {
  key: RiskBandKey;
  label: string;
  minimum: number;
  maximum: number;
  meaning: string;
}

/** Lowest to highest, as the API orders them. Scores are capped at 100. */
export const RISK_BANDS: readonly RiskBandDefinition[] = [
  { key: 'low', label: 'Low', minimum: 0, maximum: 24, meaning: 'Little contextual pressure, for example high scanner severity with no other signal (22).' },
  { key: 'moderate', label: 'Moderate', minimum: 25, maximum: 49, meaning: 'Severity without exploitation or exposure context, for example critical severity alone (30).' },
  { key: 'high', label: 'High', minimum: 50, maximum: 69, meaning: 'Severity plus significant context, for example critical severity with confirmed known exploitation (55).' },
  { key: 'severe', label: 'Severe', minimum: 70, maximum: 84, meaning: 'Several strong signals together, for example critical severity, known exploitation and exploit probability above 0.50 (70).' },
  { key: 'immediate', label: 'Immediate', minimum: 85, maximum: 100, meaning: 'Nearly every signal is present, for example the severe example plus external production exposure (85). The default pull request policy blocks newly introduced immediate-risk findings.' },
];

export function riskBandRange(band: RiskBandDefinition): string {
  return `${band.minimum}–${band.maximum}`;
}

/** The six additive Risk v1 factors with their default weights (docs/risk-v1.md). */
export const RISK_FACTORS: readonly { factor: string; contribution: string }[] = [
  { factor: 'Scanner severity', contribution: 'Unknown or low 5, medium 12, high 22, critical 30' },
  { factor: 'Confirmed known exploitation (KEV)', contribution: '25' },
  { factor: 'Exploit probability (EPSS)', contribution: 'Below 0.01: 0; up to 0.05: 3; up to 0.20: 6; up to 0.50: 10; above 0.50: 15' },
  { factor: 'Runtime exposure', contribution: 'Not running 0, development/test 3, production internal 7, production external 15' },
  { factor: 'Asset criticality', contribution: 'Low 0, normal 3, high 7, critical 10' },
  { factor: 'Scanner-reported fix available', contribution: '5' },
];

export interface GlossaryTerm {
  term: string;
  definition: string;
}

export interface GlossarySection {
  /** Stable fragment for links such as /help#risk-bands. */
  id: string;
  title: string;
  summary: string;
  terms: readonly GlossaryTerm[];
}

export const GLOSSARY: readonly GlossarySection[] = [
  {
    id: 'severity-vs-risk',
    title: 'Severity versus risk',
    summary: 'Repocheck keeps what the scanner reported separate from how urgent the finding is for you.',
    terms: [
      { term: 'Scanner severity', definition: 'The rating the scanner reported: unknown, low, medium, high or critical. Repocheck stores it as reported and never rewrites it.' },
      { term: 'Risk score', definition: 'A number from 0 to 100 that adds up six factors: severity, confirmed known exploitation, exploit probability, runtime exposure, asset criticality and whether a fix is reported. Each evaluation is retained with its model version and inputs.' },
      { term: 'Risk band', definition: 'The named range the score falls in: low, moderate, high, severe or immediate. Sort and filter on the band to decide what to work on first.' },
      { term: 'Not evaluated', definition: 'No risk evaluation exists for the finding yet. This is different from a low score.' },
      { term: 'Unknown context', definition: 'Exploitation, exploit probability, exposure and asset criticality stay unknown until a trusted source supplies them. An unknown factor adds nothing and is shown as unknown, not as a confirmed negative.' },
    ],
  },
  {
    id: 'finding-statuses',
    title: 'Finding statuses',
    summary: 'A finding has two independent layers: what the scans say (lifecycle) and what people are doing about it (work status).',
    terms: [
      { term: 'Active', definition: 'The latest eligible scan evidence still observes the finding.' },
      { term: 'Resolved', definition: 'A later complete scan of the same scope no longer observes it. Only scan evidence resolves a finding; a person cannot mark it resolved.' },
      { term: 'Regressed', definition: 'A resolved finding was observed again. Its work status reopens to untriaged with the same owner.' },
      { term: 'Historical', definition: 'Known only from historical scan results, such as an older scan that arrived after a newer one. It keeps its evidence but does not count as current presence.' },
      { term: 'Work status', definition: 'Untriaged, triaged, fix planned, remediating, verifying or closed. Work status records progress and ownership; it never changes the lifecycle, the evidence or the risk score.' },
      { term: 'New / changed transitions', definition: 'Labels on the latest lifecycle event: first seen, changed metadata, resolved or regressed.' },
    ],
  },
  {
    id: 'exceptions',
    title: 'Exceptions',
    summary: 'An exception is an explicit, expiring decision that one finding is acceptable for now.',
    terms: [
      { term: 'Accepted risk', definition: 'The risk is known and accepted for a period, with compensating controls described.' },
      { term: 'Not affected', definition: 'A VEX statement that the product is not affected, with one justification code.' },
      { term: 'False positive', definition: 'The scanner result is wrong.' },
      { term: 'Suppression', definition: 'Intentional noise, for example a test fixture.' },
      { term: 'Exception lifecycle', definition: 'Requested, then active (approved), rejected or revoked. Every exception has a justification, an owner and a hard expiry of at most 365 days; once expired it never becomes effective again. An exception never changes the finding or its risk score; policies decide how to apply it.' },
    ],
  },
  {
    id: 'gates-and-checks',
    title: 'Policies, gates and checks',
    summary: 'Policies turn findings and evidence into a recorded pass, warn or block decision.',
    terms: [
      { term: 'Policy', definition: 'A versioned set of rules. Pull request policies judge what a change introduces; release policies judge one immutable artifact digest.' },
      { term: 'Pass / warn / block', definition: 'The decision of a policy evaluation. The final decision is the strongest rule outcome. Each evaluation is retained and can be replayed.' },
      { term: 'Default pull request policy', definition: 'Blocks new secrets, new known-exploited, new critical and new immediate-risk findings, expired exceptions and missing or stale evidence; warns on new high and unknown intelligence.' },
      { term: 'Pull request check', definition: 'The policy decision published to Gitea as a commit status for an exact head and merge base. Off by default; it needs a completed scan of both commits.' },
      { term: 'Release readiness', definition: 'A release policy decision for one sha256 artifact digest, based on its newest completed provenance-bound scan, its SBOM and the exceptions in force.' },
    ],
  },
  {
    id: 'sources',
    title: 'Sources and collectors',
    summary: 'Scan evidence reaches Repocheck through a producer; Repocheck itself does not run arbitrary scanners in your repositories.',
    terms: [
      { term: 'Project and repository', definition: 'Inventory records. A project groups repositories; a repository is the source that scans and findings belong to. Registering them does not fetch or scan anything.' },
      { term: 'Scan ingest', definition: 'A CI job or the source poller sends a raw scanner report with a service token that holds the scans:ingest scope. The report is retained as evidence and processed into findings.' },
      { term: 'Gitea binding', definition: 'Links a registered repository to a Gitea repository so pull request webhooks and checks can be matched to it.' },
      { term: 'Collector', definition: 'An agent on one Docker host. It sends heartbeats and, if enabled, host inventory and offline runtime image scans. Contact is stale after 180 seconds and offline after 900 seconds without a heartbeat.' },
      { term: 'Repository assessment', definition: 'A quick, isolated scan of a public GitHub repository, used for adoption decisions. It does not create an owned repository.' },
    ],
  },
  {
    id: 'evidence',
    title: 'Evidence',
    summary: 'Every conclusion points back to retained, hashed evidence.',
    terms: [
      { term: 'Evidence', definition: 'An immutable stored object, such as a raw scan report, SBOM, attestation or provenance statement, identified by its SHA-256 digest.' },
      { term: 'Observation', definition: 'One finding as seen in one scan. Findings link to the exact observations and evidence that support them.' },
      { term: 'Scan comparison', definition: 'What a scan introduced, resolved or kept relative to a baseline scan of the same scope.' },
      { term: 'SBOM', definition: 'A software bill of materials listing the components of an artifact, used for dependency paths and blast radius.' },
      { term: 'Security Passport', definition: 'An immutable release evidence manifest that records what was scanned, decided and signed, including known gaps.' },
    ],
  },
];

/** Every fragment the help page renders, so links can be checked. */
export const HELP_ANCHORS: readonly string[] = ['getting-started', 'risk-bands', ...GLOSSARY.map((section) => section.id)];

export function helpHref(anchor: string): string {
  if (!HELP_ANCHORS.includes(anchor)) throw new Error(`Unknown help anchor: ${anchor}`);
  return `/help#${anchor}`;
}
