import assert from 'node:assert/strict';
import test from 'node:test';

import { identifierError, scanNameLookup, scanRowLabel } from '../lib/scan-labels.ts';
import { riskMixText } from '../lib/posture.ts';
import type { ProjectDTO, RepositoryDTO, ScanDTO } from '../lib/types.ts';

const ORG = '00000000-0000-4000-8000-000000000001';
const PROJECT = '00000000-0000-4000-8000-000000000002';
const REPOSITORY = '00000000-0000-4000-8000-000000000003';

function scan(changes: Partial<ScanDTO> = {}): ScanDTO {
  return { scanId: '00000000-0000-4000-8000-000000000004', organisationId: ORG, projectId: PROJECT, repositoryId: REPOSITORY,
    state: 'completed', stage: null, createdAt: '2026-12-11T04:58:00Z', startedAt: null, completedAt: null,
    sourceKind: 'trivy', scannerVersion: '0.58.1', reportDigest: 'a'.repeat(64), evidenceId: '00000000-0000-4000-8000-000000000005', ...changes };
}

const project: ProjectDTO = { projectId: PROJECT, organisationId: ORG, slug: 'shop', name: 'Shop', createdAt: '2026-01-01T00:00:00Z' };
const repository: RepositoryDTO = { repositoryId: REPOSITORY, organisationId: ORG, projectId: PROJECT, displayUri: 'gitea.example/shop/web', createdAt: '2026-01-01T00:00:00Z' };

test('scan rows are labelled by repository, then project, then scanner; never by a bare identifier', () => {
  const names = scanNameLookup([project], [repository]);
  assert.deepEqual(scanRowLabel(scan(), names), { title: 'gitea.example/shop/web', project: 'Shop', scanner: 'trivy 0.58.1' });
  assert.deepEqual(scanRowLabel(scan({ repositoryId: null }), names), { title: 'Shop', project: null, scanner: 'trivy 0.58.1' });
  assert.deepEqual(scanRowLabel(scan(), scanNameLookup()), { title: 'trivy scan', project: null, scanner: 'trivy 0.58.1' });
  assert.deepEqual(scanRowLabel(scan({ sourceKind: '', scannerVersion: '' }), scanNameLookup()).title, 'Scanner scan');
});

test('repositories without a display URI do not become row labels', () => {
  const names = scanNameLookup([project], [{ ...repository, displayUri: null }]);
  assert.equal(scanRowLabel(scan(), names).title, 'Shop');
});

test('typed identifiers are validated with a plain hint', () => {
  assert.equal(identifierError('', 'finding'), null);
  assert.equal(identifierError(' 1b4e28ba-2fa1-41d2-883f-0016d3cca427 ', 'finding'), null);
  assert.match(identifierError('CVE-2024-1234', 'finding') ?? '', /full finding ID/);
});

test('project risk mix has a text form, most urgent first, skipping empty bands', () => {
  assert.equal(riskMixText({ immediate: 2, severe: 0, high: 5, moderate: 0, low: 1, not_evaluated: 3 }),
    '2 Immediate · 5 High · 1 Low · 3 Not evaluated');
  assert.equal(riskMixText({ immediate: 0, severe: 0, high: 0, moderate: 0, low: 0, not_evaluated: 0 }), '');
});
