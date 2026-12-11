'use client';

import { createContext, useContext, type ReactNode } from 'react';
import { readFindingAccess, NO_FINDING_PERMISSIONS } from '../lib/finding-access';
import { useApiQuery, useConnection } from './connection-provider';
import { ApiError } from '../lib/api';
import { AsyncState } from './ui';

const AccessContext = createContext({ permissions: NO_FINDING_PERMISSIONS, reload: () => {} });

export function FindingAccessProvider({ findingId, children }: { findingId: string; children: ReactNode }) {
  const { connection } = useConnection();
  const query = useApiQuery<unknown>(`/api/v1/findings/${findingId}/access`);
  const permissions = query.data === null ? null : readFindingAccess(query.data, findingId, connection?.organisation.id ?? '');
  const error = query.error ?? (!query.loading && query.data !== null && !permissions ? new ApiError('Current Finding permissions could not be verified.', 502, 'INVALID_FINDING_ACCESS') : null);
  return <AccessContext.Provider value={{ permissions: permissions ?? NO_FINDING_PERMISSIONS, reload: query.reload }}>
    <AsyncState loading={query.loading} error={error} onRetry={query.reload} />
    {children}
  </AccessContext.Provider>;
}

export function useFindingAccess() { return useContext(AccessContext); }
