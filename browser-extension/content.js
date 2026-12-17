(() => {
  const DEFAULT_MASK_TITLE = "🔒 受保护页面";
  const LOCK_FAVICON_URI =
    "data:image/svg+xml," +
    encodeURIComponent(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
        <rect width="24" height="24" rx="6" fill="#1E293B"/>
        <path d="M8 11V8a4 4 0 0 1 8 0v3M6.5 11h11a1.5 1.5 0 0 1 1.5 1.5v6A1.5 1.5 0 0 1 17.5 20h-11A1.5 1.5 0 0 1 5 18.5v-6A1.5 1.5 0 0 1 6.5 11Z"
              stroke="#60A5FA" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>`
    );

  let patterns = [];
  let maskTitle = DEFAULT_MASK_TITLE;
  let enabled = true;
  let isMasked = false;
  let savedTitle = "";
  let savedIcons = [];
  let titleObserver = null;

  function matchesProtectedRule() {
    if (!enabled || !Array.isArray(patterns) || patterns.length === 0) return false;
    const url = (location.href || "").toLowerCase();
    const title = (savedTitle || document.title || "").toLowerCase();
    return patterns.some((raw) => {
      const p = String(raw || "").trim().toLowerCase()
        .replace(/^https?:\/\//, "")
        .replace(/^\*\./, "")
        .replace(/\/$/, "");
      if (!p) return false;
      return url.includes(p) || title.includes(p);
    });
  }

  function applyMask() {
    if (isMasked) {
      if (document.title !== maskTitle) document.title = maskTitle;
      return;
    }

    savedTitle = document.title || "";
    savedIcons = [];
    const existingIcons = document.querySelectorAll('link[rel*="icon"]');
    existingIcons.forEach((el) => {
      savedIcons.push({ rel: el.rel, href: el.href, type: el.type || "" });
      el.remove();
    });

    const lockLink = document.createElement("link");
    lockLink.rel = "icon";
    lockLink.type = "image/svg+xml";
    lockLink.href = LOCK_FAVICON_URI;
    lockLink.dataset.aplkMask = "1";
    (document.head || document.documentElement).appendChild(lockLink);

    document.title = maskTitle;
    isMasked = true;
  }

  function removeMask() {
    if (!isMasked) return;
    isMasked = false;

    document.querySelectorAll('link[data-aplk-mask="1"]').forEach((el) => el.remove());
    if (document.head) {
      if (savedIcons.length > 0) {
        savedIcons.forEach((info) => {
          const link = document.createElement("link");
          link.rel = info.rel || "icon";
          link.href = info.href;
          if (info.type) link.type = info.type;
          document.head.appendChild(link);
        });
      } else {
        // Sites without explicit <link rel="icon"> rely on /favicon.ico; restore explicitly so browser refreshes tab icon
        const fallback = document.createElement("link");
        fallback.rel = "icon";
        fallback.href = `${location.origin}/favicon.ico`;
        document.head.appendChild(fallback);
      }
    }

    if (savedTitle) {
      document.title = savedTitle;
    }
  }

  function syncMaskState() {
    if (document.hidden && matchesProtectedRule()) {
      applyMask();
    } else {
      removeMask();
    }
  }

  function ensureObserver() {
    if (titleObserver || !document.head) return;
    titleObserver = new MutationObserver(() => {
      if (isMasked && document.hidden) {
        if (document.title !== maskTitle) {
          savedTitle = document.title;
          document.title = maskTitle;
        }
      } else if (!isMasked && !document.hidden) {
        savedTitle = document.title;
      }
    });
    titleObserver.observe(document.head, { subtree: true, childList: true, characterData: true });
  }

  function loadSettings() {
    chrome.storage.local.get(["aplk_enabled", "aplk_patterns", "aplk_mask_title"], (res) => {
      enabled = res.aplk_enabled !== false;
      patterns = Array.isArray(res.aplk_patterns) ? res.aplk_patterns : [];
      maskTitle = (res.aplk_mask_title || DEFAULT_MASK_TITLE).trim() || DEFAULT_MASK_TITLE;
      syncMaskState();
    });
  }

  document.addEventListener("visibilitychange", () => {
    ensureObserver();
    syncMaskState();
  });

  window.addEventListener("DOMContentLoaded", () => {
    ensureObserver();
    syncMaskState();
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (changes.aplk_enabled) enabled = changes.aplk_enabled.newValue !== false;
    if (changes.aplk_patterns) patterns = Array.isArray(changes.aplk_patterns.newValue) ? changes.aplk_patterns.newValue : [];
    if (changes.aplk_mask_title) maskTitle = (changes.aplk_mask_title.newValue || DEFAULT_MASK_TITLE).trim() || DEFAULT_MASK_TITLE;
    syncMaskState();
  });

  loadSettings();
})();
