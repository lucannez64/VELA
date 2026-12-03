// Translates text produced by VELA's Rust code (errors, toasts, statuses)
// with the shared catalogue in catalogue/core-messages.json. Rust keeps producing
// English; each app calls localizeCoreMessage where that text is shown.
//
// A catalogue key is the Rust format string, e.g. "Sync failed: {e}". Its
// placeholders match any text; the matched values are translated too, since
// they are often another core message ("Sync failed: Folder not found").
import catalogue from './catalogue/core-messages.json';

type Entry = {
  pattern: RegExp;
  tokens: string[];
  french: string;
  literalLength: number;
};

const PLACEHOLDER = /\{[^{}]*\}/g;
const MAX_DEPTH = 3;

const exact = new Map<string, string>();
const templates: Entry[] = [];

for (const [english, french] of Object.entries(catalogue.fr as Record<string, string>)) {
  const tokens = english.match(PLACEHOLDER) ?? [];
  if (tokens.length === 0) {
    exact.set(english, french);
    continue;
  }
  const literals = english.split(PLACEHOLDER);
  const source = literals
    .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('([\\s\\S]+?)');
  templates.push({
    pattern: new RegExp(`^${source}$`),
    tokens,
    french,
    literalLength: literals.join('').length,
  });
}
// Most specific first: "Sync failed: {e}" before "{e}".
templates.sort((a, b) => b.literalLength - a.literalLength);

function translate(message: string, depth: number): string {
  const direct = exact.get(message);
  if (direct !== undefined) return direct;
  if (depth >= MAX_DEPTH) return message;
  for (const entry of templates) {
    const match = entry.pattern.exec(message);
    if (!match) continue;
    const values = match.slice(1).map((value) => translate(value, depth + 1));
    const named = new Map<string, string>();
    const positional: string[] = [];
    entry.tokens.forEach((token, index) => {
      if (token === '{}') positional.push(values[index]);
      else if (!named.has(token)) named.set(token, values[index]);
    });
    let next = 0;
    return entry.french.replace(PLACEHOLDER, (token) => {
      if (token === '{}') return positional[next++] ?? token;
      return named.get(token) ?? token;
    });
  }
  return message;
}

/** `message` in `language`; unchanged when English or not in the catalogue. */
export function localizeCoreMessage(message: string, language: string): string {
  if (language !== 'fr' || !message) return message;
  return translate(message, 0);
}
