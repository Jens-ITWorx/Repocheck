"use client";

import Link from "next/link";

import { RISK_BANDS, helpHref, riskBandRange } from "../lib/glossary";
import { completedCount, deriveOnboardingSteps, hasItems, ONBOARDING_PATHS, showFirstRun, type OnboardingStep, type StepState } from "../lib/onboarding";
import { useApiQuery, useConnection } from "./connection-provider";

const STATE_LABEL: Record<StepState, string> = { done: "Done", todo: "To do", unknown: "Unknown" };

function firstProjectId(value: unknown): string | null {
  if (typeof value !== "object" || value === null) return null;
  const items = (value as { items?: unknown }).items;
  if (!Array.isArray(items)) return null;
  const id = (items[0] as { projectId?: unknown } | undefined)?.projectId;
  return typeof id === "string" ? id : null;
}

function useOnboardingSteps(always: boolean): { steps: OnboardingStep[]; settled: boolean } {
  const projects = useApiQuery<unknown>(ONBOARDING_PATHS.projects);
  const repositories = useApiQuery<unknown>(ONBOARDING_PATHS.repositories);
  const scans = useApiQuery<unknown>(ONBOARDING_PATHS.scans);
  const completedScans = useApiQuery<unknown>(ONBOARDING_PATHS.completedScans);
  const core = {
    projects: projects.error ? null : hasItems(projects.data),
    repositories: repositories.error ? null : hasItems(repositories.data),
    scans: scans.error ? null : hasItems(scans.data),
    completedScans: completedScans.error ? null : hasItems(completedScans.data),
  };
  // The remaining reads only matter while setup is incomplete (or on Help);
  // a set-up organisation does not pay for them on every Overview load.
  const detail = always || !(core.projects && core.repositories && core.completedScans);
  const giteaBindings = useApiQuery<unknown>(detail ? ONBOARDING_PATHS.giteaBindings : null);
  const collectors = useApiQuery<unknown>(detail ? ONBOARDING_PATHS.collectors : null);
  const untriaged = useApiQuery<unknown>(detail ? ONBOARDING_PATHS.untriagedFindings : null);
  const queries = [projects, repositories, scans, completedScans, giteaBindings, collectors, untriaged];
  const steps = deriveOnboardingSteps({
    ...core,
    giteaBindings: giteaBindings.error ? null : hasItems(giteaBindings.data),
    collectors: collectors.error ? null : hasItems(collectors.data),
    untriagedFindings: untriaged.error ? null : hasItems(untriaged.data),
  }, projects.error ? null : firstProjectId(projects.data));
  return { steps, settled: queries.every((query) => !query.loading) };
}

function StepList({ steps, headingLevel }: { steps: OnboardingStep[]; headingLevel: "h3" | "h4" }) {
  const Heading = headingLevel;
  return (
    <ol className="onboarding-steps">
      {steps.map((step, index) => (
        <li key={step.id} className="onboarding-step" data-step-state={step.state}>
          <span className="onboarding-step__marker" aria-hidden="true">{step.state === "done" ? "✓" : index + 1}</span>
          <div className="onboarding-step__copy">
            <Heading className="onboarding-step__title">
              {step.title} <span className="state-badge" data-state-tone={step.state === "done" ? "verified" : step.state === "todo" ? "warning" : "neutral"}>
                <span className="state-badge__marker" aria-hidden="true" />{STATE_LABEL[step.state]}
              </span>
            </Heading>
            <p>{step.description}</p>
            <p className="muted">{step.status}</p>
            {step.state !== "done" && <p><Link href={step.href}>{step.linkLabel}<span className="visually-hidden"> for step {index + 1}: {step.title}</span></Link></p>}
          </div>
        </li>
      ))}
    </ol>
  );
}

/**
 * First-run checklist for Overview. Renders nothing until every read settles,
 * and nothing once the organisation has a project, repository, source and a
 * completed scan, so it disappears naturally as data arrives.
 */
export function FirstRunChecklist() {
  const { connection } = useConnection();
  if (!connection) return null;
  return <FirstRunPanel />;
}

function FirstRunPanel() {
  const { steps, settled } = useOnboardingSteps(false);
  if (!settled || !showFirstRun(steps)) return null;
  return (
    <section className="section onboarding" aria-labelledby="first-run-title">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Getting started</p>
          <h2 id="first-run-title">Set up your organisation</h2>
          <p>{completedCount(steps)} of {steps.length} steps done. Each step reads the current data of this organisation; it is checked off when the data exists.</p>
        </div>
        <Link href={helpHref("getting-started")}>Help and glossary</Link>
      </div>
      <StepList steps={steps} headingLevel="h3" />
    </section>
  );
}

/** Always-visible checklist for the Help page, including finished steps. */
export function GettingStartedStatus() {
  const { connection } = useConnection();
  if (!connection) return <p className="muted">Connect to see which steps this organisation has completed.</p>;
  return <GettingStartedLive />;
}

function GettingStartedLive() {
  const { steps, settled } = useOnboardingSteps(true);
  return (
    <>
      <p role="status" aria-live="polite">{settled ? `${completedCount(steps)} of ${steps.length} steps done for this organisation.` : "Checking this organisation's setup…"}</p>
      <StepList steps={steps} headingLevel="h3" />
    </>
  );
}

/**
 * Accessible inline explanation for a risk band display: a native disclosure
 * (keyboard and screen reader operable, no hover) plus a link to the glossary.
 */
export function RiskBandHelp({ summary = "What do risk bands mean?" }: { summary?: string }) {
  return (
    <details className="risk-band-help">
      <summary>{summary}</summary>
      <div className="risk-band-help__body">
        <p>The risk score (0–100) adds scanner severity, known exploitation, exploit probability, runtime exposure, asset criticality and fix availability. The band is the range the score falls in.</p>
        <dl className="risk-band-help__bands">
          {RISK_BANDS.slice().reverse().map((band) => (
            <div key={band.key}>
              <dt><span className={`risk-badge risk-badge--${band.key}`}><span className="risk-badge__marker" aria-hidden="true" />{band.label}</span> {riskBandRange(band)}</dt>
              <dd>{band.meaning}</dd>
            </div>
          ))}
        </dl>
        <p><Link href={helpHref("risk-bands")}>Risk bands in the glossary</Link> · <Link href={helpHref("severity-vs-risk")}>Severity versus risk</Link></p>
      </div>
    </details>
  );
}
