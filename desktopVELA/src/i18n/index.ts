import { en, type TranslationKey } from './en';
import { fr } from './fr';

export type { TranslationKey };

export type Language = 'en' | 'fr';

export type TranslationVars = Record<string, string | number>;

function detectLanguage(): Language {
  if (typeof navigator === 'undefined') return 'en';
  return navigator.language.toLowerCase().startsWith('fr') ? 'fr' : 'en';
}

/** The UI language: French only when the system/browser language is French. */
export const language: Language = detectLanguage();

/** BCP-47 locale for date/number formatting, matching the UI language. */
export const locale = language === 'fr' ? 'fr-FR' : 'en-US';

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
