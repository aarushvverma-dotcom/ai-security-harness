"use strict";
// Polls a small status document. Page regions are re-fetched only when something changed.
(() => {
  const offline = document.getElementById("offline");
  let revision = document.body.dataset.revision;

  function services(list) {
    for (const s of list) {
      const item = document.querySelector(`[data-service="${s.name}"]`);
      if (!item) continue;
      item.className = `svc-${s.level}`;
      item.title = s.detail;
      item.querySelector("b").textContent = s.state;
    }
  }

  async function refresh() {
    const response = await fetch(location.href, { headers: { Accept: "text/html" } });
    if (!response.ok) return false;
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    for (const region of document.querySelectorAll("[data-live]")) {
      const next = page.querySelector(`[data-live="${region.dataset.live}"]`);
      // Never replace a region while someone is using a control inside it.
      if (next && !region.contains(document.activeElement)) region.replaceWith(next);
    }
    return true;
  }

  async function tick() {
    try {
      const response = await fetch("/api/status");
      if (!response.ok) throw new Error(String(response.status));
      const status = await response.json();
      offline.hidden = true;
      services(status.services);
      if (status.revision !== revision && await refresh()) revision = status.revision;
    } catch {
      offline.hidden = false;
    }
    setTimeout(tick, document.hidden ? 20000 : 4000);
  }
  setTimeout(tick, 4000);
})();
