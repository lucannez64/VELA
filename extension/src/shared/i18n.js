/* Interface language for every extension context. No network calls. */
(function () {
  "use strict";
  // browser.i18n always follows the browser's language. The "Language"
  // setting (storage.local velaLanguage: "system" | "en" | "fr") can override
  // it; then the chosen _locales/<lang>/messages.json is used instead.
  const api = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;
  const KEY = "velaLanguage";
  const listeners = new Set();
  // Content scripts run in web pages and get the messages from the background.
  const inPage = typeof location !== "undefined" && !/^(chrome|moz|safari-web)-extension:$/.test(location.protocol);
  let table = null;
  let chosen = "system";

  function browserLanguage() {
    try {
      return String(api.i18n.getUILanguage() || "en").toLowerCase().startsWith("fr") ? "fr" : "en";
    } catch (_) {
      return "en";
    }
  }

  // Resolves $NAME$ placeholders the way browser.i18n.getMessage does.
  function fill(entry, substitutions) {
    const subs = substitutions == null ? [] : [].concat(substitutions).map(String);
    const resolve = text => text.replace(/\$(\d)/g, (_, n) => subs[n - 1] ?? "");
    return entry.message.replace(/\$([A-Za-z0-9_]+)\$/g, (_, name) => {
      const placeholders = entry.placeholders || {};
      const placeholder = placeholders[name] || placeholders[name.toLowerCase()];
      return placeholder ? resolve(placeholder.content) : "";
    });
  }

  function t(key, substitutions) {
    if (table && table[key]) return fill(table[key], substitutions);
    try {
      return (api && api.i18n && api.i18n.getMessage(key, substitutions)) || key;
    } catch (_) {
      return key;
    }
  }

  async function messagesFor(language) {
    if (language !== "en" && language !== "fr") return null;
    const response = await fetch(api.runtime.getURL(`_locales/${language}/messages.json`));
    return response.json();
  }

  async function apply(preference) {
    chosen = preference === "en" || preference === "fr" ? preference : "system";
    if (chosen === "system" || chosen === browserLanguage()) {
      table = null;
      return;
    }
    try {
      table = inPage
        ? await api.runtime.sendMessage({ command: "velaLocaleMessages", language: chosen })
        : await messagesFor(chosen);
    } catch (_) {
      table = null;
    }
  }

  const ready = api && api.storage && api.storage.local
    ? api.storage.local.get(KEY).then(data => apply(data && data[KEY])).catch(() => {})
    : Promise.resolve();

  if (api && api.storage && api.storage.onChanged) {
    api.storage.onChanged.addListener((changes, area) => {
      if (area !== "local" || !changes[KEY]) return;
      apply(changes[KEY].newValue).then(() => listeners.forEach(listener => listener()));
    });
  }

  globalThis.VelaI18n = {
    t,
    /** Resolves once the chosen language's messages are loaded. */
    ready,
    /** The setting: "system", "en" or "fr". */
    getLanguage: () => chosen,
    setLanguage: language => api.storage.local.set({ [KEY]: language }),
    /** Called after the setting changes and the new messages are loaded. */
    onChange: listener => listeners.add(listener),
    /** For the background: a locale's messages, for content scripts. */
    messagesFor,
  };
})();
