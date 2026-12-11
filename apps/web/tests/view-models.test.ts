import assert from "node:assert/strict";
import test from "node:test";
import { findingScopePath, readFindingScopePage } from "../lib/finding-scope.ts";

import {
  appendQuery,
  applyFindingFilters,
  clearFindingFilters,
  findingApiPath,
  findingQueueContext,
  findingQueueDetailPath,
  findingQueueReturnPath,
  findingSearchParams,
  formatTimestamp,
  pageParams,
  readFindingResolutionProof,
  readFindingSearch,
  safeExternalHref,
  updateFindingCursor,
  updateFindingFilter,
  updateFindingLimit,
} from "../lib/view-models.ts";

test("resolution evidence comes from a distinct verification scan on this finding's resolved event", () => {
  const identifier = (n: number) => `00000000-0000-4000-8000-00000000000${n}`;
  const findingId = identifier(1);
  const resolutionProof = { scanId: identifier(2), assessmentId: identifier(3), evidenceId: identifier(4), reportDigest: `sha256:${"a".repeat(64)}` };
  const event = { findingId, eventId: identifier(5), kind: "resolved" as const, sequence: 2, createdAt: "2026-12-05T12:23:02Z", scanId: identifier(6), assessmentId: identifier(7), resolutionProof };
  assert.deepEqual(readFindingResolutionProof(event, findingId), resolutionProof);
  assert.equal(readFindingResolutionProof(event, identifier(8)), null);
  assert.equal(readFindingResolutionProof({ ...event, kind: "changed" }, findingId), null);
  assert.equal(readFindingResolutionProof({ ...event, resolutionProof: { ...resolutionProof, scanId: event.scanId } }, findingId), null);
  assert.equal(readFindingResolutionProof({ ...event, resolutionProof: { ...resolutionProof, evidenceId: "../settings" } }, findingId), null);
});

test("Finding details keep the current Explorer filters and cursor in an internal return link", () => {
  const id = "00000000-0000-4000-8000-000000000001";
  const cursor = `opaque.${"a".repeat(64)}`;
  const search = readFindingSearch(`assignee=me&overdue=true&projectId=${id}&state=active&limit=25&cursor=${cursor}`);
  const link = new URL(findingQueueDetailPath(id, findingQueueContext(search)), "https://workspace.invalid");
  assert.equal(link.pathname, `/findings/${id}`);
  const back = findingQueueReturnPath(link.searchParams);
  assert.ok(back?.startsWith("/findings?"));
  assert.deepEqual(readFindingSearch(back!.slice("/findings".length)), search);
  assert.equal(link.searchParams.size, 1);
  assert.equal(findingQueueContext(readFindingSearch("")), null);
  assert.equal(findingQueueReturnPath(new URLSearchParams()), null);
  for (const invalid of ["https://other.invalid", "projectId=wrong", "assignee=wrong", "cursor=bad", "state=active&state=resolved", "state=active&next=%2Fadmin", "transition=", "limit=050"]) {
    assert.equal(findingQueueReturnPath(new URLSearchParams({ queue: invalid })), null, invalid);
  }
  link.searchParams.append("queue", "state=active");
  assert.equal(findingQueueReturnPath(link.searchParams), null);
});

test("Finding scope pages keep the repository project and the opaque cursor bound", () => {
  const uuid = (index: number) => `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
  const organisationId = uuid(1), projectId = uuid(2);
  const items = Array.from({ length: 25 }, (_, index) => ({ organisationId, projectId, repositoryId: uuid(index + 10), displayUri: null }));
  const page = { items, nextCursor: "opaque+cursor=" };
  assert.equal(findingScopePath("repositories", page.nextCursor, projectId),
    `/api/v1/repositories?limit=25&projectId=${projectId}&cursor=opaque%2Bcursor%3D`);
  assert.equal(readFindingScopePage(page, "repositories", organisationId, null, projectId)?.items[0].id, items[0].repositoryId);
  assert.equal(readFindingScopePage(page, "repositories", organisationId, null, uuid(3)), null);
  assert.equal(readFindingScopePage(page, "repositories", uuid(3), null, projectId), null);
  assert.equal(readFindingScopePage(page, "repositories", organisationId, page.nextCursor, projectId), null);
  assert.equal(readFindingScopePage({ ...page, items: [items[0]] }, "repositories", organisationId, null, projectId), null);
});

test("Finding Explorer search preserves supported conjunctive filters and bounds the limit", () => {
  const state = readFindingSearch(
    "?state=active&severity=critical&type=vulnerability&projectId=p1&repositoryId=r2&scanId=s3&change=regressed&riskBand=immediate&limit=999&cursor=opaque",
  );

  assert.deepEqual(state, {
    state: "active",
    severity: "critical",
    type: "vulnerability",
    projectId: "p1",
    repositoryId: "r2",
    scanId: "s3",
    change: "regressed",
    riskBand: "immediate",
    workStatus: "",
    assignee: "",
    overdue: "",
    exception: "",
    limit: 250,
    cursor: "opaque",
  });
  assert.equal(
    findingApiPath(state),
    "/api/v1/findings?state=active&severity=critical&type=vulnerability&projectId=p1&repositoryId=r2&scanId=s3&change=regressed&riskBand=immediate&limit=250&cursor=opaque",
  );
});

test("triage filters keep 'me' in the URL and resolve it only for the API", () => {
  const me = "b1234567-b123-4123-8123-a123456789ab";
  const state = readFindingSearch("?workStatus=remediating&assignee=me&overdue=true&exception=none&limit=25");
  assert.equal(state.assignee, "me");
  assert.equal(
    findingApiPath(state, me),
    `/api/v1/findings?workStatus=remediating&assignee=${me}&overdue=true&exception=none&limit=25`,
  );
  // Without a known viewer the query is withheld instead of silently widened.
  assert.equal(findingApiPath(state, null), null);
  // Unknown values are dropped, not forwarded.
  const junk = readFindingSearch("?workStatus=resolved&assignee=bob&overdue=yes&exception=all");
  assert.deepEqual([junk.workStatus, junk.assignee, junk.overdue, junk.exception], ["", "", "", ""]);
  assert.equal(readFindingSearch("?assignee=unassigned").assignee, "unassigned");
});

test("filter changes clear cursor while retaining other filters and limit", () => {
  const updated = updateFindingFilter(
    "?state=active&severity=high&limit=25&cursor=old-page",
    "severity",
    "critical",
  );

  assert.equal(updated, "state=active&severity=critical&limit=25");
  assert.equal(readFindingSearch(updated).cursor, null);
});

test("clearing filters keeps the page size and removes cursor", () => {
  assert.equal(
    clearFindingFilters("?type=secret&scanId=abc&limit=15&cursor=next"),
    "limit=15",
  );
});

test("applying the filter form is conjunctive and resets pagination", () => {
  assert.equal(
    applyFindingFilters("?state=active&projectId=p&cursor=next&limit=20", {
      state: "resolved",
      severity: "critical",
      scanId: "s",
    }),
    "state=resolved&severity=critical&projectId=p&scanId=s&limit=20",
  );
});

test("changing page size resets a cursor-bound page", () => {
  assert.equal(updateFindingLimit("?state=active&limit=50&cursor=old", 25), "state=active&limit=25");
});

test("pagination changes only the cursor and keeps the current filters", () => {
  const first = "?projectId=p&scanId=s&limit=30";
  const next = updateFindingCursor(first, "page-two");
  const state = readFindingSearch(next);
  assert.equal(state.projectId, "p");
  assert.equal(state.scanId, "s");
  assert.equal(state.limit, 30);
  assert.equal(state.cursor, "page-two");
});

test("query helpers omit absent cursors and append encoded values", () => {
  assert.equal(pageParams(0, null).toString(), "limit=1");
  assert.equal(
    appendQuery("/api/v1/projects", new URLSearchParams({ q: "a b" })),
    "/api/v1/projects?q=a+b",
  );
  assert.equal(findingSearchParams(readFindingSearch("?cursor=one"), { includeCursor: false }).has("cursor"), false);
});

test("external links allow only absolute HTTP(S) destinations", () => {
  assert.equal(safeExternalHref("https://example.com/path"), "https://example.com/path");
  assert.equal(safeExternalHref("http://example.com"), "http://example.com/");
  assert.equal(safeExternalHref("javascript:alert(1)"), null);
  assert.equal(safeExternalHref("//example.com"), null);
  assert.equal(safeExternalHref("not a URL"), null);
  assert.equal(safeExternalHref(null), null);
});

test("timestamp formatting handles missing and malformed values", () => {
  assert.equal(formatTimestamp(null), "—");
  assert.equal(formatTimestamp("not-a-date"), "Unknown time");
  assert.match(formatTimestamp("2026-10-02T12:00:00Z"), /2026/);
});
