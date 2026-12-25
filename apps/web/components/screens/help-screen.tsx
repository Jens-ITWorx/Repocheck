import Link from "next/link";

import { GLOSSARY, RISK_BANDS, RISK_FACTORS, riskBandRange } from "../../lib/glossary";
import { GettingStartedStatus } from "../getting-started";
import { PageHeader } from "../ui";

export function HelpScreen() {
  return (
    <div className="workspace-page help-page">
      <PageHeader compact title="Help and glossary" description="How to get started, and what the terms on each screen mean." />

      <nav className="section help-contents" aria-labelledby="help-contents-title">
        <h2 id="help-contents-title">On this page</h2>
        <ul className="inline-links">
          <li><a href="#getting-started">Getting started</a></li>
          <li><a href="#risk-bands">Risk bands</a></li>
          {GLOSSARY.map((section) => <li key={section.id}><a href={`#${section.id}`}>{section.title}</a></li>)}
        </ul>
      </nav>

      <section className="section help-section" id="getting-started" aria-labelledby="getting-started-title" tabIndex={-1}>
        <div className="section-heading"><div>
          <h2 id="getting-started-title">Getting started</h2>
          <p>Repocheck shows findings once scan evidence has arrived for a registered repository. These steps follow that path; each one is checked against the current data of your organisation.</p>
        </div></div>
        <GettingStartedStatus />
        <details className="help-details">
          <summary>Ways to send a first scan</summary>
          <ul>
            <li><strong>CI or a script:</strong> create a service token with the <code className="code">scans:ingest</code> scope in <Link href="/settings?section=access">Settings → Access</Link> and send a Trivy JSON report to <code className="code">POST /api/v1/scans/ingest</code>.</li>
            <li><strong>Source poller:</strong> the standalone installation can poll registered repositories and scan new commits; it also supplies evidence for Gitea pull request checks.</li>
            <li><strong>Collector:</strong> <Link href="/runtime">enrol a Collector</Link> on a Docker host for inventory and offline runtime image scans.</li>
            <li><strong>Public GitHub repository:</strong> request an isolated <Link href="/assessments">repository assessment</Link> before adopting a dependency.</li>
          </ul>
        </details>
      </section>

      <section className="section help-section" id="risk-bands" aria-labelledby="risk-bands-title" tabIndex={-1}>
        <div className="section-heading"><div>
          <h2 id="risk-bands-title">Risk bands</h2>
          <p>Every evaluated finding has a risk score from 0 to 100 and the band that score falls in. The bands are fixed by the Risk v1 model; an organisation can tune factor weights in a new model version, not the band ranges.</p>
        </div></div>
        <div className="table-wrap">
          <table className="data-table">
            <caption className="muted">Risk bands from highest to lowest</caption>
            <thead><tr><th scope="col">Band</th><th scope="col">Score</th><th scope="col">What it means</th></tr></thead>
            <tbody>
              {RISK_BANDS.slice().reverse().map((band) => (
                <tr key={band.key}>
                  <th scope="row"><span className={`risk-badge risk-badge--${band.key}`}><span className="risk-badge__marker" aria-hidden="true" />{band.label}</span></th>
                  <td>{riskBandRange(band)}</td>
                  <td>{band.meaning}</td>
                </tr>
              ))}
              <tr>
                <th scope="row"><span className="risk-badge risk-badge--not-evaluated"><span className="risk-badge__marker" aria-hidden="true" />Not evaluated</span></th>
                <td>None</td>
                <td>No risk evaluation exists yet. This is not the same as a low score.</td>
              </tr>
            </tbody>
          </table>
        </div>
        <h3>How the score is built</h3>
        <p>The default model adds these contributions and caps the total at 100. A factor without trusted data adds nothing and stays visibly unknown.</p>
        <dl className="key-values">
          {RISK_FACTORS.map((factor) => <div key={factor.factor}><dt>{factor.factor}</dt><dd>{factor.contribution}</dd></div>)}
        </dl>
        <p>Open a finding to see its exact contributions, model version and evaluation history. <Link href="/findings?riskBand=immediate&state=active">Show active immediate-risk findings</Link>.</p>
      </section>

      {GLOSSARY.map((section) => (
        <section key={section.id} className="section help-section" id={section.id} aria-labelledby={`${section.id}-title`} tabIndex={-1}>
          <div className="section-heading"><div>
            <h2 id={`${section.id}-title`}>{section.title}</h2>
            <p>{section.summary}</p>
          </div></div>
          <dl className="glossary-terms">
            {section.terms.map((term) => <div key={term.term}><dt>{term.term}</dt><dd>{term.definition}</dd></div>)}
          </dl>
        </section>
      ))}
    </div>
  );
}
