/* Loads a page's scripts once the interface language is ready. */
(function () {
  "use strict";
  // <script src="../shared/boot.js" data-then="a.js b.js">: the listed
  // scripts build translated text as soon as they run, so they wait for the
  // "Language" setting's messages, then load in order.
  const scripts = (document.currentScript.dataset.then || "").split(/\s+/).filter(Boolean);
  const ready = globalThis.VelaI18n ? globalThis.VelaI18n.ready : Promise.resolve();
  ready.then(async () => {
    for (const src of scripts) {
      await new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = src;
        script.onload = resolve;
        script.onerror = reject;
        document.body.appendChild(script);
      });
    }
  });
})();
