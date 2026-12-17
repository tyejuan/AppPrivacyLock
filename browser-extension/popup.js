const enabledToggle = document.getElementById("enabledToggle");
const addCurrentBtn = document.getElementById("addCurrentBtn");
const addManualBtn = document.getElementById("addManualBtn");
const patternInput = document.getElementById("patternInput");
const maskTitleInput = document.getElementById("maskTitleInput");
const saveTitleBtn = document.getElementById("saveTitleBtn");
const patternList = document.getElementById("patternList");
const emptyHint = document.getElementById("emptyHint");

let patterns = [];

function render() {
  patternList.innerHTML = "";
  emptyHint.style.display = patterns.length === 0 ? "block" : "none";
  patterns.forEach((p, idx) => {
    const li = document.createElement("li");
    const span = document.createElement("span");
    span.textContent = p;
    const btn = document.createElement("button");
    btn.className = "btn-del";
    btn.textContent = "移除";
    btn.addEventListener("click", () => {
      patterns.splice(idx, 1);
      chrome.storage.local.set({ aplk_patterns: patterns }, render);
    });
    li.appendChild(span);
    li.appendChild(btn);
    patternList.appendChild(li);
  });
}

function addPattern(raw) {
  const clean = String(raw || "").trim().toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .replace(/\/$/, "");
  if (!clean) return;
  if (!patterns.includes(clean)) {
    patterns.push(clean);
    chrome.storage.local.set({ aplk_patterns: patterns }, render);
  }
}

chrome.storage.local.get(["aplk_enabled", "aplk_patterns", "aplk_mask_title"], (res) => {
  enabledToggle.checked = res.aplk_enabled !== false;
  patterns = Array.isArray(res.aplk_patterns) ? res.aplk_patterns : [];
  maskTitleInput.value = res.aplk_mask_title || "🔒 受保护页面";
  render();
});

enabledToggle.addEventListener("change", () => {
  chrome.storage.local.set({ aplk_enabled: enabledToggle.checked });
});

saveTitleBtn.addEventListener("click", () => {
  const title = maskTitleInput.value.trim() || "🔒 受保护页面";
  maskTitleInput.value = title;
  chrome.storage.local.set({ aplk_mask_title: title });
  saveTitleBtn.textContent = "已保存";
  setTimeout(() => (saveTitleBtn.textContent = "保存"), 1000);
});

addManualBtn.addEventListener("click", () => {
  addPattern(patternInput.value);
  patternInput.value = "";
});

patternInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    addPattern(patternInput.value);
    patternInput.value = "";
  }
});

addCurrentBtn.addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs && tabs[0];
    if (!tab || !tab.url) return;
    try {
      const u = new URL(tab.url);
      if (u.protocol === "http:" || u.protocol === "https:") {
        addPattern(u.hostname);
      }
    } catch {
      // Ignore internal browser pages
    }
  });
});
