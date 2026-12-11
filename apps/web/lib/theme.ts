// The page follows the system colour scheme unless the user pins one in Settings.
export type ThemePreference = 'system' | 'light' | 'dark';
export const THEME_STORAGE_KEY = 'vulnweave-color-scheme';

// Runs inline before first paint (see layout); kept tiny and dependency free.
export const THEME_BOOT_SCRIPT = `try{var t=localStorage.getItem('${THEME_STORAGE_KEY}');if(t==='light'||t==='dark'){document.querySelector('meta[name="color-scheme"]').content=t;}var d=t==='light'||t==='dark'?t:(matchMedia('(prefers-color-scheme: light)').matches?'light':'dark');document.documentElement.dataset.theme=d;}catch(e){}`;

export function parsePreference(value: string | null): ThemePreference {
  return value === 'light' || value === 'dark' ? value : 'system';
}

export function resolveTheme(preference: ThemePreference, systemPrefersLight: boolean): 'light' | 'dark' {
  if (preference !== 'system') return preference;
  return systemPrefersLight ? 'light' : 'dark';
}

export function readPreference(): ThemePreference {
  try {
    return parsePreference(localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    return 'system';
  }
}

export function applyPreference(preference: ThemePreference): void {
  try {
    if (preference === 'system') localStorage.removeItem(THEME_STORAGE_KEY);
    else localStorage.setItem(THEME_STORAGE_KEY, preference);
  } catch {
    // Storage may be blocked; the scheme still applies to this page.
  }
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) meta.content = preference === 'system' ? 'light dark' : preference;
  document.documentElement.dataset.theme = resolveTheme(preference, matchMedia('(prefers-color-scheme: light)').matches);
}

// Keeps data-theme (read by the Nexus canvas) current when the system scheme or another tab changes.
export function watchTheme(): () => void {
  const media = matchMedia('(prefers-color-scheme: light)');
  const sync = () => {
    document.documentElement.dataset.theme = resolveTheme(readPreference(), media.matches);
    const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
    const preference = readPreference();
    if (meta) meta.content = preference === 'system' ? 'light dark' : preference;
  };
  media.addEventListener('change', sync);
  window.addEventListener('storage', sync);
  return () => {
    media.removeEventListener('change', sync);
    window.removeEventListener('storage', sync);
  };
}
