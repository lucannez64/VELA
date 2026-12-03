import { useSyncExternalStore } from 'react';
import { en, type TranslationKey } from './en';
import { fr } from './fr';

export type { TranslationKey };

export type Language = 'en' | 'fr';

/** The "Language" setting: follow the system, or a fixed language. */
export type LanguagePreference = 'system' | Language;

export type TranslationVars = Record<string, string | number>;

const STORAGE_KEY = 'vela.language';

function systemLanguage(): Language {
  if (typeof navigator === 'undefined') return 'en';
  return navigator.language.toLowerCase().startsWith('fr') ? 'fr' : 'en';
}

function storedPreference(): LanguagePreference {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    if (value === 'en' || value === 'fr') return value;
  } catch {
    // Storage unavailable: follow the system.
  }
  return 'system';
}

function resolve(preference: LanguagePreference): Language {
  return preference === 'system' ? systemLanguage() : preference;
}

function localeFor(lang: Language): string {
  return lang === 'fr' ? 'fr-FR' : 'en-US';
}

/** The UI language. Changes when the "Language" setting changes. */
export let language: Language = resolve(storedPreference());

/** BCP-47 locale for date/number formatting, matching the UI language. */
export let locale = localeFor(language);

const listeners = new Set<() => void>();

/**
 * Apply the "Language" setting. The choice is also kept in localStorage so
 * the next start (and the quick-search window) opens in it right away,
 * before settings are loaded from the backend.
 */
export function setLanguagePreference(preference: LanguagePreference): void {
  try {
    if (preference === 'system') localStorage.removeItem(STORAGE_KEY);
    else localStorage.setItem(STORAGE_KEY, preference);
  } catch {
    // Not persisted; still applied for this session.
  }
  const next = resolve(preference);
  if (next === language) return;
  language = next;
  locale = localeFor(next);
  if (typeof document !== 'undefined') document.documentElement.lang = next;
  listeners.forEach((listener) => listener());
}

// Another window (main app or quick search) changed the setting.
if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event) => {
    if (event.key === STORAGE_KEY) setLanguagePreference(storedPreference());
  });
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Re-render the calling component when the language changes. */
export function useLanguage(): Language {
  return useSyncExternalStore(subscribe, () => language);
}

const dictionaries: Record<Language, Record<TranslationKey, string>> = { en, fr };

/**
 * Translate a key, interpolating `{name}` placeholders from `vars`.
 * Unknown placeholders are left untouched rather than dropped.
 */
export function t(key: TranslationKey, vars?: TranslationVars): string {
  const template = dictionaries[language][key] ?? en[key];
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match,
  );
}

function isPlural(count: number): boolean {
  // French treats 0 and 1 as singular; English only 1.
  return language === 'fr' ? count > 1 : count !== 1;
}

/**
 * Pick between a singular and a plural key.
 * `count` is always available to the template as `{count}`.
 */
export function tp(
  count: number,
  one: TranslationKey,
  other: TranslationKey,
  vars?: TranslationVars,
): string {
  return t(isPlural(count) ? other : one, { count, ...vars });
}
