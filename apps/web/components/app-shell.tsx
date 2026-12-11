"use client";

import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";

import type { Credentials } from "../lib/api";
import { NAVIGATION, activeItem, navigationAllowed, shouldFocusMainAfterNavigation } from "../lib/navigation";
import { watchTheme } from "../lib/theme";
import { CommandPalette } from "./command-palette";
import { Icon } from "./icons";
import { useConnection } from "./connection-provider";
import { AsyncState, ShortId } from "./ui";
import brandIcon from "../app/icon.png";

function humanize(value: string) {
  return value
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function Brand({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <Link className="app-brand" href="/" aria-label="Repocheck overview" onClick={onNavigate}>
      <Image className="app-brand__mark" src={brandIcon} alt="" width={34} height={34} unoptimized />
      <strong className="app-brand__wordmark">Repocheck</strong>
    </Link>
  );
}

function ConnectionPage({ title, description, children }: {
  title: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <div className="connect-shell">
      <a className="skip-link" href="#main-content">Skip to content</a>
      <header className="connect-header"><Brand /></header>
      <main className="connect-main" id="main-content" tabIndex={-1}>
        <div className="connect-intro">
          <div className="connect-intro__copy"><h1>{title}</h1><p>{description}</p></div>
          <div className="connect-weave" aria-hidden="true" />
        </div>
        <section className="connect-panel panel" aria-labelledby="connect-title">{children}</section>
      </main>
    </div>
  );
}

function ConnectionGate({
  authMode,
  authAvailable,
  allowDevelopment,
  connecting,
  error,
  connect,
}: {
  authMode: "token" | "oidc";
  authAvailable: boolean;
  allowDevelopment: boolean;
  connecting: boolean;
  error: ReturnType<typeof useConnection>["error"];
  connect: ReturnType<typeof useConnection>["connect"];
}) {
  const [token, setToken] = useState("");
  const [subject, setSubject] = useState("");
  const [attempt, setAttempt] = useState<Credentials["kind"] | null>(null);
  const [hydrated, setHydrated] = useState(false);

  useEffect(() => {
    setHydrated(true);
  }, []);

  if (authMode === "oidc") {
    if (connecting) {
      return (
        <ConnectionPage title="Opening Repocheck" description="Your workspace will open after your session is checked.">
          <div className="connect-progress" role="status">
            <span className="async-state__pulse" aria-hidden="true" />
            <span id="connect-title">Checking your session…</span>
          </div>
        </ConnectionPage>
      );
    }
    return (
      <ConnectionPage title="Sign in to Repocheck" description="Use your organisation’s identity provider to open your security workspace.">
        <div className="connect-panel__heading">
          <h2 id="connect-title">Organization sign-in</h2>
          <p>Continue with the account provisioned for your organisation.</p>
        </div>

        {error ? <AsyncState loading={false} error={error} /> : null}
        {authAvailable ? (
          <a className="button button--primary connect-submit" href="/api/auth/login">
            Continue with organization sign-in
            <span aria-hidden="true"> →</span>
          </a>
        ) : null}
        {error && !authAvailable ? (
          <button className="button connect-submit" type="button" onClick={() => window.location.reload()}>Retry sign-in service</button>
        ) : null}
        <p className="connect-retention">
          Sign out when you finish on a shared device.
        </p>
      </ConnectionPage>
    );
  }

  async function submit(credentials: Credentials) {
    setAttempt(credentials.kind);
    try {
      await connect(credentials);
      if (credentials.kind === "token") setToken("");
      if (credentials.kind === "development") setSubject("");
    } catch {
      // The provider retains a sanitized ApiError for the accessible message below.
    } finally {
      setAttempt(null);
    }
  }

  function submitToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = token.trim();
    if (!value || connecting) return;
    void submit({ kind: "token", token: value });
  }

  function submitDevelopment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = subject.trim();
    if (!value || connecting) return;
    void submit({ kind: "development", subject: value });
  }

  return (
    <ConnectionPage title="Connect to your workspace" description="Investigate findings, prioritise fixes and review the evidence behind each release.">
      <div className="connect-panel__heading">
        <h2 id="connect-title">Sign in to Repocheck</h2>
        <p>Connect with a token issued by your organisation.</p>
      </div>

      {error ? <AsyncState loading={false} error={error} /> : null}
      {connecting ? (
        <div className="connect-progress" role="status" aria-live="polite">
          <span className="async-state__pulse" aria-hidden="true" />
          {attempt === "development" ? "Verifying development identity…" : "Verifying token and organisation…"}
        </div>
      ) : null}

      <form className="connect-form" onSubmit={submitToken}>
        <div className="field">
          <label htmlFor="api-token">API token</label>
          <input
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            className="control-input"
            aria-describedby="token-scopes"
            id="api-token"
            name="token"
            onChange={(event) => setToken(event.currentTarget.value)}
            placeholder="Paste a Repocheck API token"
            required
            spellCheck={false}
            type="password"
            value={token}
            disabled={!hydrated || connecting}
          />
          <span className="field__hint" id="token-scopes">For service tokens, daily review uses <code>findings:read</code>, <code>scans:read</code> and <code>evidence:read</code>.</span>
        </div>
        <button className="button button--primary connect-submit" type="submit" disabled={connecting || !token.trim()}>
          {connecting && attempt === "token" ? "Connecting…" : "Connect securely"}
          <span aria-hidden="true"> →</span>
        </button>
      </form>

      {allowDevelopment ? (
        <>
          <div className="connect-divider"><span>Development access</span></div>
          <form className="connect-form connect-form--development" onSubmit={submitDevelopment}>
            <div className="field">
              <label htmlFor="development-subject">Development subject</label>
              <input
                autoComplete="username"
                className="control-input"
                id="development-subject"
                name="subject"
                onChange={(event) => setSubject(event.currentTarget.value)}
                placeholder="local-admin"
                required
                value={subject}
                disabled={!hydrated || connecting}
              />
              <span className="field__hint">Local development only. Access is still checked by the API.</span>
            </div>
            <button className="button button--quiet connect-submit" type="submit" disabled={connecting || !subject.trim()}>
              {connecting && attempt === "development" ? "Connecting…" : "Connect development identity"}
            </button>
          </form>
        </>
      ) : null}

      <p className="connect-retention">
        Your credentials stay in this tab’s memory. Reloading or closing the tab clears the connection.
      </p>
    </ConnectionPage>
  );
}

const COLLAPSE_KEY = "vulnweave-sidebar-collapsed";
const MOBILE_QUERY = "(max-width: 900px)";

function subscribeViewport(notify: () => void) {
  const query = window.matchMedia(MOBILE_QUERY);
  query.addEventListener("change", notify);
  return () => query.removeEventListener("change", notify);
}

const mobileViewport = () => window.matchMedia(MOBILE_QUERY).matches;
const serverViewport = () => false;

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(COLLAPSE_KEY) === "true";
  } catch {
    return false;
  }
}

function Sidebar({
  pathname,
  administrator,
  collapsed,
  onNavigate,
  onToggleCollapsed,
}: {
  pathname: string;
  administrator: boolean;
  collapsed: boolean;
  onNavigate: () => void;
  onToggleCollapsed: () => void;
}) {
  const activeHref = activeItem(pathname)?.href;
  const activeGroup = NAVIGATION.find((group) => group.items.some((item) => item.href === activeHref))?.label ?? null;
  const [toggle, setToggle] = useState<{ pathname: string; label: string | null } | null>(null);
  const openGroup = toggle?.pathname === pathname ? toggle.label : activeGroup;

  return (
    <nav
      className={`app-sidebar${collapsed ? " app-sidebar--collapsed" : ""}`}
      id="primary-navigation"
      aria-label="Primary navigation"
    >
      <div className="app-sidebar__brand">
        <Brand onNavigate={onNavigate} />
        <button type="button" className="app-nav-toggle" aria-label="Close navigation" onClick={onNavigate}><Icon name="close" /></button>
      </div>
      <div className="app-sidebar__groups">
        {NAVIGATION.map((group) => {
          const label = group.label;
          const panelId = label === null ? undefined : `sidebar-section-${group.icon}`;
          const open = label === null || openGroup === label;
          return (
            <div className={`app-nav-group${label === null ? "" : " app-nav-group--secondary"}`} key={label ?? "workspace"}>
              {label !== null ? (
                <button
                  type="button"
                  className={`app-nav-link app-nav-group__toggle${activeGroup === label ? " app-nav-group__toggle--active" : ""}`}
                  aria-controls={panelId}
                  aria-expanded={open}
                  title={collapsed ? label : undefined}
                  onClick={() => setToggle({ pathname, label: open ? null : label })}
                >
                  <Icon name={group.icon} />
                  <span className="app-nav-link__label">{label}</span>
                  <Icon name="chevron" size={13} />
                </button>
              ) : null}
              <ul id={panelId} hidden={!open}>
                {group.items.filter(item => navigationAllowed(item, administrator)).map((item) => {
                  const active = activeHref === item.href;
                  return (
                    <li key={item.key}>
                      <Link
                        aria-current={active ? "page" : undefined}
                        className={`app-nav-link${active ? " app-nav-link--active" : ""}`}
                        href={item.href}
                        onClick={onNavigate}
                        title={collapsed ? item.label : undefined}
                      >
                        <Icon name={item.key} />
                        <span className="app-nav-link__label">{item.label}</span>
                      </Link>
                    </li>
                  );
              })}
            </ul>
          </div>
          );
        })}
      </div>
      <button className="app-sidebar__collapse" type="button" onClick={onToggleCollapsed} aria-pressed={collapsed}>
        <Icon name={collapsed ? "expand" : "collapse"} />
        <span className="app-nav-link__label">{collapsed ? "Expand sidebar" : "Collapse sidebar"}</span>
      </button>
    </nav>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const {
    connection,
    connecting,
    error,
    allowDevelopment,
    authMode,
    authAvailable,
    sessionVersion,
    connect,
    disconnect,
  } = useConnection();
  const pathname = usePathname() ?? "/";
  const [mobileNavigationOpen, setMobileNavigationOpen] = useState(false);
  const mobile = useSyncExternalStore(subscribeViewport, mobileViewport, serverViewport);
  const drawerRef = useRef<HTMLDialogElement>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const paletteRef = useRef<HTMLDialogElement>(null);

  // React applies autoFocus only on mount, so focus the search field each time it opens.
  function openPalette() {
    const dialog = paletteRef.current;
    if (!dialog || dialog.open || drawerRef.current?.open) return;
    dialog.showModal();
    dialog.querySelector("input")?.focus();
  }

  async function signOut() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await disconnect();
    } catch {
      // ConnectionProvider retains a fixed safe error while keeping the connection active.
    } finally {
      setSigningOut(false);
    }
  }

  useEffect(() => {
    drawerRef.current?.close();
    setMobileNavigationOpen(false);
  }, [pathname, mobile, sessionVersion]);

  // Declared after the drawer effect so a closing drawer restores its focus first.
  const previousPathname = useRef<string | null>(null);
  useEffect(() => {
    const previous = previousPathname.current;
    previousPathname.current = pathname;
    if (!shouldFocusMainAfterNavigation(previous, pathname)) return;
    document.getElementById("main-content")?.focus({ preventScroll: true });
  }, [pathname]);

  useEffect(() => {
    setCollapsed(readCollapsed());
    return watchTheme();
  }, []);

  useEffect(() => {
    const open = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        openPalette();
      }
    };
    window.addEventListener("keydown", open);
    return () => window.removeEventListener("keydown", open);
  }, []);

  function toggleCollapsed() {
    setCollapsed((value) => {
      try {
        localStorage.setItem(COLLAPSE_KEY, String(!value));
      } catch {
        // A blocked storage only means the choice is not remembered.
      }
      return !value;
    });
  }

  if (!connection) {
    return (
      <ConnectionGate
        authMode={authMode}
        authAvailable={authAvailable}
        allowDevelopment={allowDevelopment}
        connecting={connecting}
        error={error}
        connect={connect}
      />
    );
  }

  const { actor, organisation } = connection;
  const isDemo = organisation.mode.toLowerCase() === "demo";
  const actorLabel = actor.role ? humanize(actor.role) : humanize(actor.actor_type);
  const section = activeItem(pathname);
  const group = NAVIGATION.find((candidate) => candidate.items.some((item) => item.href === section?.href))?.label ?? null;
  const sidebar = <Sidebar
    pathname={pathname}
    administrator={actor.actor_type === "user" && actor.role === "administrator"}
    collapsed={!mobile && collapsed}
    onNavigate={() => drawerRef.current?.close()}
    onToggleCollapsed={toggleCollapsed}
  />;

  return (
    <div className={`app-shell${collapsed ? " app-shell--collapsed" : ""}`}>
      <a className="skip-link" href="#main-content">Skip to content</a>
      {mobile ? (
        <dialog className="app-drawer" ref={drawerRef} aria-label="Workspace navigation"
          onClose={() => setMobileNavigationOpen(false)}
          onClick={event => { if (event.target === event.currentTarget) drawerRef.current?.close(); }}>
          {sidebar}
        </dialog>
      ) : sidebar}
      <div className="app-frame">
        {error ? <div className="app-shell__auth-error"><AsyncState loading={false} error={error} /></div> : null}
        <header className="app-topbar">
          <button
            className="app-nav-toggle"
            type="button"
            aria-expanded={mobileNavigationOpen}
            aria-controls="primary-navigation"
            onClick={() => {
              drawerRef.current?.showModal();
              setMobileNavigationOpen(true);
              drawerRef.current?.querySelector<HTMLElement>('[aria-current="page"]')?.focus();
            }}
          >
            <Icon name={mobileNavigationOpen ? "close" : "menu"} />
            <span className="visually-hidden">{mobileNavigationOpen ? "Close navigation" : "Open navigation"}</span>
          </button>
          <p className="app-topbar__context">
            {group ? <span className="app-topbar__group">{group}</span> : null}
            {section ? <strong>{section.label}</strong> : null}
          </p>
          <button className="app-search" type="button" onClick={openPalette}>
            <Icon name="search" size={16} />
            <span>Search or jump to…</span>
            <kbd>Ctrl K</kbd>
          </button>
          <div className="app-topbar__identity">
            <div className="app-organisation">
              <strong className="app-organisation__name">{organisation.name}</strong>
              <span className={`mode-badge mode-badge--${isDemo ? "demo" : "real"}`}>
                <span aria-hidden="true" />
                {isDemo ? "Demo" : "Live"}
              </span>
            </div>
            <div className="app-actor" aria-label="Signed-in actor context">
              <span className="app-actor__avatar" aria-hidden="true">{actorLabel.slice(0, 1)}</span>
              <span className="app-actor__text">
                <span className="app-actor__role">{actorLabel}</span>
                <span className="app-actor__detail">
                  {actor.actor_type === "service"
                    ? <>{actor.scopes.length} {actor.scopes.length === 1 ? "scope" : "scopes"} · <ShortId value={actor.actor_id} /></>
                    : <ShortId value={actor.actor_id} />}
                </span>
              </span>
            </div>
            <button
              className="button button--quiet app-disconnect"
              type="button"
              onClick={() => void signOut()}
              disabled={signingOut}
              title={authMode === "oidc" ? "Sign out" : "Disconnect"}
            >
              <Icon name="logout" size={16} />
              <span>{authMode === "oidc" ? (signingOut ? "Signing out…" : "Sign out") : "Disconnect"}</span>
            </button>
          </div>
        </header>
        <main key={`${sessionVersion}\u0000${pathname}`} className="workspace-main" id="main-content" tabIndex={-1} data-area={group ? group.toLowerCase().replace(/[^a-z]+/g, "-") : "workspace"}>
          {children}
        </main>
        <footer className="app-footer">
          <span>Repocheck <span aria-hidden="true">·</span> Security control plane</span>
          <span>{isDemo ? "Demo dataset — synthetic security data" : "Live organisation data"}</span>
        </footer>
      </div>
      <CommandPalette dialogRef={paletteRef} administrator={actor.actor_type === "user" && actor.role === "administrator"} />
    </div>
  );
}
