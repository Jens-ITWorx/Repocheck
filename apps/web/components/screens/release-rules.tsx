import Link from "next/link";
import { findingExceptionPath } from "../../lib/finding-exceptions";
import { RELEASE_REASON_LABELS, RELEASE_RULE_LABELS, type ReleaseRuleResult } from "../../lib/releases";
import { humanize } from "../../lib/view-models";
import { ShortId, StateBadge } from "../ui";

/** Both preview and retained decisions display the server's rule results. */
export function ReleaseRules({ rules }: { rules: ReleaseRuleResult[] }) {
  return <div className="table-wrap" tabIndex={0} role="region" aria-label="Release rules">
    <table className="data-table">
      <caption>Release rules for this digest</caption>
      <thead><tr><th scope="col">Rule</th><th scope="col">Before exceptions</th><th scope="col">Outcome</th><th scope="col">Why / next step</th></tr></thead>
      <tbody>{rules.map(rule => <tr key={rule.key}>
        <th scope="row">{RELEASE_RULE_LABELS[rule.key]}{!rule.assessed && <p className="muted">Not assessed by this policy</p>}</th>
        <td><StateBadge state={rule.preExceptionOutcome} /></td><td><StateBadge state={rule.outcome} /></td>
        <td>{rule.violationCount === 0 ? <span className="muted">No violations</span> : <>
          <ul className="stack">{rule.violations.map((item, index) => <li key={`${item.findingId ?? "artifact"}-${item.reason}-${index}`}>
            {item.findingId && <><Link href={`/findings/${item.findingId}`}>Finding <ShortId value={item.findingId} /></Link>{" · "}</>}
            {RELEASE_REASON_LABELS[item.reason] ?? humanize(item.reason)}
            {item.waivedByExceptionId && item.findingId && <> · <Link href={findingExceptionPath(item.findingId, item.waivedByExceptionId)}>Waiving exception <ShortId value={item.waivedByExceptionId} /></Link></>}
          </li>)}</ul>
          {rule.violationsTruncated && <p className="muted">Showing {rule.violations.length} of {rule.violationCount} violations.</p>}
        </>}{rule.waivedCount > 0 && <p className="muted">{rule.waivedCount} waived by an exception valid at evaluation time.</p>}</td>
      </tr>)}</tbody>
    </table>
  </div>;
}
