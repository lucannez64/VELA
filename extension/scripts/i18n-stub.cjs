// `browser.i18n` for tests: serves the real English messages, with `$1`-style
// substitutions resolved through each message's placeholders, like the browser.
const messages = require('../_locales/en/messages.json');

function getMessage(key, substitutions) {
  const entry = messages[key];
  if (!entry) return '';
  const subs = substitutions == null ? [] : [].concat(substitutions).map(String);
  const resolve = (text) => text.replace(/\$(\d)/g, (_, n) => subs[n - 1] ?? '');
  return entry.message.replace(/\$([A-Za-z0-9_]+)\$/g, (_, name) => {
    const placeholder = entry.placeholders?.[name] ?? entry.placeholders?.[name.toLowerCase()];
    return placeholder ? resolve(placeholder.content) : '';
  });
}

module.exports = { getMessage, getUILanguage: () => 'en' };
