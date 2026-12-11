"use client";

import { useEffect, useState } from "react";
import { ApiError } from "../lib/api";
import { readVerifiedEstateDetail, type EstateEvaluationBinding } from "../lib/estate";
import { useApiQuery } from "./connection-provider";

export function useEstateDetail(path: string | null, binding: EstateEvaluationBinding) {
  const { collectorId, hostIdentity, organisationId, evaluationId, evaluationDigest } = binding;
  const query = useApiQuery<unknown>(path);
  const key = JSON.stringify([collectorId, hostIdentity, organisationId, evaluationId, evaluationDigest]);
  const [checked, setChecked] = useState<{ raw: unknown; key: string; value: Awaited<ReturnType<typeof readVerifiedEstateDetail>> } | null>(null);
  useEffect(() => {
    if (query.data === null) return;
    const raw = query.data;
    let current = true;
    void readVerifiedEstateDetail(raw, { collectorId, hostIdentity, organisationId, evaluationId, evaluationDigest }).then(value => {
      if (current) setChecked({ raw, key, value });
    });
    return () => { current = false; };
  }, [query.data, collectorId, hostIdentity, organisationId, evaluationId, evaluationDigest, key]);
  const verification = query.data !== null && checked && checked.raw === query.data && checked.key === key ? checked : null;
  const verifying = query.data !== null && verification === null;
  return {
    data: !query.loading ? verification?.value ?? null : null,
    loading: query.loading || verifying,
    error: query.error ?? (verification?.value === null ? new ApiError("The retained estate decision does not match its digests.", 502, "INVALID_ESTATE_RESPONSE") : null),
    reload: query.reload,
  };
}
