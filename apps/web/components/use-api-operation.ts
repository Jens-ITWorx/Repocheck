'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError } from '../lib/api.ts';

interface OperationCallbacks<T> {
  onSuccess: (result: T) => void;
  onError: (error: ApiError) => void;
  onSettled?: () => void;
}

/** One user action at a time. Leaving its screen suppresses all late callbacks.
 * Aborting a write is not a rollback; the next read remains authoritative.
 */
export function useApiOperation() {
  const [pending, setPending] = useState(false);
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => { active.current?.abort(); }, []);

  const run = useCallback(async <T,>(operation: (signal: AbortSignal) => Promise<T>, callbacks: OperationCallbacks<T>) => {
    if (active.current) return false;
    const controller = new AbortController();
    active.current = controller;
    setPending(true);
    let completed = false;
    try {
      const result = await operation(controller.signal);
      if (!controller.signal.aborted) {
        callbacks.onSuccess(result);
        completed = true;
      }
    } catch (cause) {
      if (!controller.signal.aborted) callbacks.onError(cause instanceof ApiError
        ? cause : new ApiError('The operation could not be completed.', 0, 'OPERATION_FAILED'));
    } finally {
      if (!controller.signal.aborted) {
        active.current = null;
        setPending(false);
        callbacks.onSettled?.();
      }
    }
    return completed;
  }, []);
  return { pending, run };
}
