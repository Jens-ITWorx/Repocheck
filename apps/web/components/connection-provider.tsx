'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { ApiError, fetchApi, fetchPassportExport, fetchPassportEvidenceExport, fetchPassportSupplementExport, fetchNexusCaptureExport, fetchLabRunReceipt, postApi } from '../lib/api.ts';
import type { Credentials } from '../lib/api.ts';
import { idleQuery, queryKey, rejectQuery, resolveQuery, startQuery, viewQuery, type QueryState } from '../lib/query-state.ts';
import type { ActorDTO, OrganisationDTO } from '../lib/types.ts';

export interface ActiveConnection {
  actor: ActorDTO;
  organisation: OrganisationDTO;
}

interface ConnectionContextValue {
  connection: ActiveConnection | null;
  connecting: boolean;
  error: ApiError | null;
  allowDevelopment: boolean;
  authMode: 'token' | 'oidc';
  authAvailable: boolean;
  sessionVersion: number;
  connect: (credentials: Credentials) => Promise<void>;
  disconnect: () => Promise<void>;
  refreshIdentity: () => Promise<void>;
  request: <T>(path: string, signal?: AbortSignal) => Promise<T>;
  downloadPassport: (path: string, signal?: AbortSignal) => Promise<Uint8Array<ArrayBuffer>>;
  downloadPassportEvidence: (path: string, signal?: AbortSignal) => Promise<Uint8Array<ArrayBuffer>>;
  downloadPassportSupplement: (path: string, signal?: AbortSignal) => Promise<Uint8Array<ArrayBuffer>>;
  downloadNexusCapture: (path: string, signal?: AbortSignal) => Promise<Uint8Array<ArrayBuffer>>;
  downloadLabReceipt: (path: string, signal?: AbortSignal) => Promise<Uint8Array<ArrayBuffer>>;
  send: <T>(path: string, payload: unknown, signal?: AbortSignal) => Promise<T>;
}

interface ConnectionProviderProps {
  children: ReactNode;
  allowDevelopment: boolean;
  authMode?: 'token' | 'oidc';
}

interface SessionCredentials {
  credentials: Credentials;
  version: number;
  csrfToken: string | null;
}

const ConnectionContext = createContext<ConnectionContextValue | null>(null);
const AUTH_REQUEST_TIMEOUT_MS = 10_000;
const AUTH_RESPONSE_LIMIT = 16 * 1024;
const CSRF_TOKEN = /^[0-9a-f]{64}$/;

function asApiError(error: unknown): ApiError {
  return error instanceof ApiError
    ? error
    : new ApiError('The connection could not be verified.', 0, 'CONNECTION_FAILED');
}

function canceledError(): ApiError {
  return new ApiError('The request was canceled.', 0, 'REQUEST_ABORTED');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function authStatusError(status: number): ApiError {
  const message = status === 401
    ? 'Sign in to continue.'
    : status === 403
      ? 'The sign-in request could not be verified.'
      : 'Sign-in could not be completed.';
  const code = status === 401
    ? 'AUTHENTICATION_REQUIRED'
    : status === 403
      ? 'AUTHENTICATION_REJECTED'
      : 'AUTHENTICATION_UNAVAILABLE';
  return new ApiError(message, status, code);
}

async function readAuthJson(response: Response): Promise<unknown> {
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/(?:[a-z0-9.+-]*\+)?json(?:\s*;|\s*$)/i.test(contentType)) {
    throw new ApiError('The sign-in service returned an invalid response.', response.status, 'INVALID_AUTH_RESPONSE');
  }
  const reader = response.body?.getReader();
  if (!reader) throw new ApiError('The sign-in service returned an invalid response.', response.status, 'INVALID_AUTH_RESPONSE');
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > AUTH_RESPONSE_LIMIT) {
        await reader.cancel();
        throw new ApiError('The sign-in service returned an invalid response.', response.status, 'INVALID_AUTH_RESPONSE');
      }
      chunks.push(value);
    }
  } catch (cause) {
    if (cause instanceof ApiError) throw cause;
    throw new ApiError('The sign-in service could not be reached.', 0, 'AUTHENTICATION_UNAVAILABLE');
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    throw new ApiError('The sign-in service returned an invalid response.', response.status, 'INVALID_AUTH_RESPONSE');
  }
}

async function fetchAuthResponse(
  path: string,
  init: RequestInit,
  signal?: AbortSignal,
): Promise<Response> {
  const origin = typeof globalThis.location === 'object' && globalThis.location
    ? globalThis.location.origin
    : 'http://localhost';
  const url = new URL(path, origin);
  if (url.origin !== origin || !url.pathname.startsWith('/api/auth/')) {
    throw new ApiError('The authentication request is invalid.', 0, 'INVALID_AUTH_PATH');
  }
  const timeout = AbortSignal.timeout(AUTH_REQUEST_TIMEOUT_MS);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  try {
    return await fetch(url, {
      ...init,
      signal: requestSignal,
      cache: 'no-store',
      redirect: 'error',
    });
  } catch (cause) {
    const reason = requestSignal.reason as { name?: string } | undefined;
    if (signal?.aborted) throw canceledError();
    if (reason?.name === 'TimeoutError') {
      throw new ApiError('The sign-in service timed out.', 0, 'REQUEST_TIMEOUT');
    }
    void cause;
    throw new ApiError('The sign-in service could not be reached.', 0, 'AUTHENTICATION_UNAVAILABLE');
  }
}

export function ConnectionProvider({
  children,
  allowDevelopment,
  authMode = 'token',
}: ConnectionProviderProps) {
  const [connection, setConnection] = useState<ActiveConnection | null>(null);
  // OIDC always checks the session on mount. Keep the server-rendered gate in
  // the same state while the workspace's Suspense boundary hydrates.
  const [connecting, setConnecting] = useState(authMode === 'oidc');
  const [error, setError] = useState<ApiError | null>(null);
  const [oidcAvailable, setOidcAvailable] = useState(false);
  const [sessionVersion, setSessionVersion] = useState(0);
  const activeSession = useRef<SessionCredentials | null>(null);
  const versionRef = useRef(0);
  const controllers = useRef(new Set<AbortController>());

  const abortOutstanding = useCallback(() => {
    for (const controller of controllers.current) controller.abort();
    controllers.current.clear();
  }, []);

  const invalidate = useCallback(() => {
    versionRef.current += 1;
    setSessionVersion(versionRef.current);
    activeSession.current = null;
    abortOutstanding();
  }, [abortOutstanding]);

  const beginAttempt = useCallback(() => {
    invalidate();
    const version = versionRef.current;
    const controller = new AbortController();
    controllers.current.add(controller);
    setConnection(null);
    setConnecting(true);
    setError(null);
    return { version, controller };
  }, [invalidate]);

  const verifyConnection = useCallback(
    async (
      credentials: Credentials,
      version: number,
      controller: AbortController,
      csrfToken: string | null,
    ): Promise<void> => {
      const ensureCurrent = () => {
        if (versionRef.current !== version || controller.signal.aborted) throw canceledError();
      };
      try {
        const actor = await fetchApi<ActorDTO>('/api/v1/me', credentials, controller.signal);
        ensureCurrent();
        if (!actor.organisation_id) {
          throw new ApiError('The identity response was incomplete.', 502, 'INVALID_IDENTITY_RESPONSE');
        }

        const organisation = await fetchApi<OrganisationDTO>(
          `/api/v1/organisations/${encodeURIComponent(actor.organisation_id)}`,
          credentials,
          controller.signal,
        );
        ensureCurrent();
        if (organisation.id !== actor.organisation_id) {
          throw new ApiError(
            'The organisation scope could not be verified.',
            502,
            'ORGANISATION_SCOPE_MISMATCH',
          );
        }

        activeSession.current = { credentials, version, csrfToken };
        setConnection({ actor, organisation });
        setConnecting(false);
        setError(null);
      } catch (cause) {
        const safeError = versionRef.current !== version || controller.signal.aborted
          ? canceledError()
          : asApiError(cause);
        if (versionRef.current === version) {
          activeSession.current = null;
          setConnection(null);
          setConnecting(false);
          setError(safeError);
        }
        throw safeError;
      } finally {
        controllers.current.delete(controller);
      }
    },
    [],
  );

  const refreshIdentity = useCallback(async (): Promise<void> => {
    const session = activeSession.current;
    if (!session) throw new ApiError('Connect before refreshing your identity.', 401, 'CONNECTION_REQUIRED');
    const { credentials, csrfToken } = session;
    const { version, controller } = beginAttempt();
    await verifyConnection(credentials, version, controller, csrfToken);
  }, [beginAttempt, verifyConnection]);

  const connect = useCallback(
    async (credentials: Credentials): Promise<void> => {
      if (authMode === 'oidc' || credentials.kind === 'session') {
        const denied = new ApiError(
          'Use the configured sign-in method for this application.',
          403,
          'AUTHENTICATION_MODE_MISMATCH',
        );
        setError(denied);
        throw denied;
      }
      if (credentials.kind === 'development' && !allowDevelopment) {
        const denied = new ApiError(
          'Development authentication is disabled for this application.',
          403,
          'DEVELOPMENT_AUTH_DISABLED',
        );
        setError(denied);
        throw denied;
      }

      const { version, controller } = beginAttempt();
      await verifyConnection(credentials, version, controller, null);
    },
    [allowDevelopment, authMode, beginAttempt, verifyConnection],
  );

  useEffect(() => {
    if (authMode !== 'oidc') {
      setOidcAvailable(false);
      return;
    }

    const { version, controller } = beginAttempt();
    let mounted = true;
    async function resumeBrowserSession() {
      try {
        const configResponse = await fetchAuthResponse(
          '/api/auth/config',
          { method: 'GET', headers: { accept: 'application/json' }, credentials: 'omit' },
          controller.signal,
        );
        if (!configResponse.ok) throw authStatusError(configResponse.status);
        const configBody = await readAuthJson(configResponse);
        if (!isRecord(configBody) || configBody.enabled !== true) {
          setOidcAvailable(false);
          throw new ApiError('Single sign-on is unavailable.', 503, 'SSO_UNAVAILABLE');
        }
        if (versionRef.current !== version || controller.signal.aborted) return;
        setOidcAvailable(true);

        const sessionResponse = await fetchAuthResponse(
          '/api/auth/session',
          { method: 'GET', headers: { accept: 'application/json' }, credentials: 'same-origin' },
          controller.signal,
        );
        if (sessionResponse.status === 401) {
          if (versionRef.current === version && mounted) {
            activeSession.current = null;
            setConnection(null);
            setConnecting(false);
            setError(null);
          }
          return;
        }
        if (!sessionResponse.ok) throw authStatusError(sessionResponse.status);
        const sessionBody = await readAuthJson(sessionResponse);
        if (!isRecord(sessionBody) || typeof sessionBody.csrfToken !== 'string' || !CSRF_TOKEN.test(sessionBody.csrfToken)) {
          throw new ApiError('The session could not be verified.', 502, 'INVALID_SESSION_RESPONSE');
        }
        await verifyConnection({ kind: 'session' }, version, controller, sessionBody.csrfToken);
      } catch (cause) {
        const safeError = versionRef.current !== version || controller.signal.aborted
          ? canceledError()
          : asApiError(cause);
        if (versionRef.current === version && mounted) {
          activeSession.current = null;
          setConnection(null);
          setConnecting(false);
          setError(safeError.code === 'REQUEST_ABORTED' ? null : safeError);
        }
      } finally {
        controllers.current.delete(controller);
      }
    }

    void resumeBrowserSession();
    return () => {
      mounted = false;
      controller.abort();
      controllers.current.delete(controller);
      if (versionRef.current === version) {
        versionRef.current += 1;
        activeSession.current = null;
      }
    };
  }, [authMode, beginAttempt, verifyConnection]);

  const disconnect = useCallback(async (): Promise<void> => {
    const session = activeSession.current;
    if (authMode === 'oidc') {
      if (!session || session.credentials.kind !== 'session' || !session.csrfToken) {
        const denied = new ApiError('The browser session could not be verified.', 401, 'AUTHENTICATION_REQUIRED');
        setError(denied);
        throw denied;
      }

      const controller = new AbortController();
      controllers.current.add(controller);
      try {
        const response = await fetchAuthResponse(
          '/api/auth/logout',
          {
            method: 'POST',
            headers: { accept: 'application/json', 'x-csrf-token': session.csrfToken },
            credentials: 'same-origin',
          },
          controller.signal,
        );
        if (response.status !== 204) throw authStatusError(response.status);
        if (
          versionRef.current !== session.version ||
          activeSession.current !== session ||
          controller.signal.aborted
        ) {
          throw canceledError();
        }
        invalidate();
        setConnection(null);
        setConnecting(false);
        setError(null);
      } catch (cause) {
        const safeError = controller.signal.aborted ? canceledError() : asApiError(cause);
        if (versionRef.current === session.version && activeSession.current === session) {
          setError(safeError);
        }
        throw safeError;
      } finally {
        controllers.current.delete(controller);
      }
      return;
    }

    invalidate();
    setConnection(null);
    setConnecting(false);
    setError(null);
  }, [authMode, invalidate]);

  useEffect(
    () => () => {
      versionRef.current += 1;
      activeSession.current = null;
      abortOutstanding();
    },
    [abortOutstanding],
  );

  const read = useCallback(
    async <T,>(path: string, signal?: AbortSignal, exportBytes: false | 'passport' | 'passport_evidence' | 'passport_supplement' | 'nexus_capture' | 'lab_receipt' = false): Promise<T> => {
      const session = activeSession.current;
      if (!session || !connection) {
        throw new ApiError('Connect before requesting Repocheck data.', 401, 'CONNECTION_REQUIRED');
      }

      const controller = new AbortController();
      const abortFromCaller = () => controller.abort(signal?.reason);
      if (signal?.aborted) abortFromCaller();
      else signal?.addEventListener('abort', abortFromCaller, { once: true });
      controllers.current.add(controller);

      try {
        const result = exportBytes
          ? await (exportBytes === 'passport' ? fetchPassportExport : exportBytes === 'passport_evidence' ? fetchPassportEvidenceExport : exportBytes === 'passport_supplement' ? fetchPassportSupplementExport : exportBytes === 'nexus_capture' ? fetchNexusCaptureExport : fetchLabRunReceipt)(path, session.credentials, controller.signal) as T
          : await fetchApi<T>(path, session.credentials, controller.signal);
        if (
          controller.signal.aborted ||
          versionRef.current !== session.version ||
          activeSession.current !== session
        ) {
          throw canceledError();
        }
        return result;
      } catch (cause) {
        if (
          controller.signal.aborted ||
          versionRef.current !== session.version ||
          activeSession.current !== session
        ) {
          throw canceledError();
        }
        const safeError = asApiError(cause);
        if (safeError.status === 401) {
          invalidate();
          setConnection(null);
          setConnecting(false);
          setError(safeError);
        }
        throw safeError;
      } finally {
        signal?.removeEventListener('abort', abortFromCaller);
        controllers.current.delete(controller);
      }
    },
    [connection, invalidate],
  );

  const request = useCallback(<T,>(path: string, signal?: AbortSignal) => read<T>(path, signal), [read]);
  const downloadPassport = useCallback((path: string, signal?: AbortSignal) => read<Uint8Array<ArrayBuffer>>(path, signal, 'passport'), [read]);
  const downloadPassportEvidence = useCallback((path: string, signal?: AbortSignal) => read<Uint8Array<ArrayBuffer>>(path, signal, 'passport_evidence'), [read]);
  const downloadPassportSupplement = useCallback((path: string, signal?: AbortSignal) => read<Uint8Array<ArrayBuffer>>(path, signal, 'passport_supplement'), [read]);
  const downloadNexusCapture = useCallback((path: string, signal?: AbortSignal) => read<Uint8Array<ArrayBuffer>>(path, signal, 'nexus_capture'), [read]);
  const downloadLabReceipt = useCallback((path: string, signal?: AbortSignal) => read<Uint8Array<ArrayBuffer>>(path, signal, 'lab_receipt'), [read]);

  const send = useCallback(
    async <T,>(path: string, payload: unknown, signal?: AbortSignal): Promise<T> => {
      const session = activeSession.current;
      if (!session || !connection) {
        throw new ApiError('Connect before changing Repocheck data.', 401, 'CONNECTION_REQUIRED');
      }
      const controller = new AbortController();
      const abortFromCaller = () => controller.abort(signal?.reason);
      if (signal?.aborted) abortFromCaller();
      else signal?.addEventListener('abort', abortFromCaller, { once: true });
      controllers.current.add(controller);
      try {
        const result = await postApi<T>(path, payload, session.credentials, session.csrfToken, controller.signal);
        if (versionRef.current !== session.version || activeSession.current !== session) throw canceledError();
        return result;
      } catch (cause) {
        if (versionRef.current !== session.version || activeSession.current !== session) throw canceledError();
        const safeError = asApiError(cause);
        if (safeError.status === 401) {
          invalidate();
          setConnection(null);
          setConnecting(false);
          setError(safeError);
        }
        throw safeError;
      } finally {
        signal?.removeEventListener('abort', abortFromCaller);
        controllers.current.delete(controller);
      }
    },
    [connection, invalidate],
  );

  const contextValue = useMemo<ConnectionContextValue>(
    () => ({
      connection,
      connecting,
      error,
      allowDevelopment,
      authMode,
      authAvailable: authMode === 'oidc' && oidcAvailable,
      sessionVersion,
      connect,
      disconnect,
      refreshIdentity,
      request,
      downloadPassport,
      downloadPassportEvidence,
      downloadPassportSupplement,
      downloadNexusCapture,
      downloadLabReceipt,
      send,
    }),
    [
      allowDevelopment,
      authMode,
      connect,
      connection,
      connecting,
      disconnect,
      refreshIdentity,
      error,
      oidcAvailable,
      request,
      downloadPassport,
      downloadPassportEvidence,
      downloadPassportSupplement,
      downloadNexusCapture,
      downloadLabReceipt,
      send,
      sessionVersion,
    ],
  );

  return <ConnectionContext.Provider value={contextValue}>{children}</ConnectionContext.Provider>;
}

export function useConnection() {
  const context = useContext(ConnectionContext);
  if (!context) throw new Error('useConnection must be used within ConnectionProvider.');
  return {
    connection: context.connection,
    connecting: context.connecting,
    error: context.error,
    allowDevelopment: context.allowDevelopment,
    authMode: context.authMode,
    authAvailable: context.authAvailable,
    sessionVersion: context.sessionVersion,
    connect: context.connect,
    disconnect: context.disconnect,
    refreshIdentity: context.refreshIdentity,
    request: context.request,
    downloadPassport: context.downloadPassport,
    downloadPassportEvidence: context.downloadPassportEvidence,
    downloadPassportSupplement: context.downloadPassportSupplement,
    downloadNexusCapture: context.downloadNexusCapture,
    downloadLabReceipt: context.downloadLabReceipt,
    send: context.send,
  };
}

/**
 * Reads one API resource. `reload()` keeps the current data visible while the
 * replacement loads: `loading` stays true for the whole request (so existing
 * guards on in-flight data still hold) and `refreshing` marks that the visible
 * data is the previous response. A different path clears the data, unless
 * `keepPrevious` is set for a list whose filters or page change in place.
 */
export function useApiQuery<T>(path: string | null, options: { keepPrevious?: boolean } = {}) {
  const context = useContext(ConnectionContext);
  if (!context) throw new Error('useApiQuery must be used within ConnectionProvider.');
  const keepPrevious = options.keepPrevious === true;
  const isConnected = context.connection !== null && !context.connecting;
  const activeKey = path !== null && isConnected
    ? queryKey(context.sessionVersion, path)
    : null;
  const [reloadCount, setReloadCount] = useState(0);
  const [state, setState] = useState<QueryState<T, ApiError>>(() => idleQuery(null));

  useEffect(() => {
    if (path === null || !isConnected || activeKey === null) {
      setState(idleQuery(activeKey));
      return;
    }

    const controller = new AbortController();
    let current = true;
    setState((previous) => startQuery(previous, activeKey, keepPrevious));
    context.request<T>(path, controller.signal).then(
      (data) => {
        if (current && !controller.signal.aborted) {
          setState(resolveQuery(activeKey, data));
        }
      },
      (cause: unknown) => {
        if (current && !controller.signal.aborted) {
          setState(rejectQuery(activeKey, asApiError(cause)));
        }
      },
    );

    return () => {
      current = false;
      controller.abort();
    };
  }, [activeKey, context.request, isConnected, keepPrevious, path, reloadCount]);

  const reload = useCallback(() => setReloadCount((value) => value + 1), []);
  return { ...viewQuery(state, activeKey, keepPrevious), reload };
}
