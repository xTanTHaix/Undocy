// =============================================================================
// I18N — loads external JSON locale packs from /i18n/<lang>.json (en, th).
// Shared single source of truth with mcp_app/ (L:\Tool\Undocy\i18n\*.json).
// =============================================================================

const LANG_KEY = "undocy.hub.lang";
const ALLOWED = ["en", "th"];

const packs = new Map();
let currentLang = "en";

export async function initI18n() {
  try {
    const saved = localStorage.getItem(LANG_KEY);
    if (saved && ALLOWED.includes(saved)) currentLang = saved;
  } catch {
    /* hardened webview storage fallback */
  }
  await Promise.all(ALLOWED.map((code) => loadLocale(code)));
  document.documentElement.lang = currentLang;
  return currentLang;
}

async function loadLocale(code) {
  if (packs.has(code)) return packs.get(code);
  try {
    const res = await fetch(`/i18n/${code}.json`, { cache: "no-store" });
    if (!res.ok) return null;
    const data = await res.json();
    packs.set(code, data);
    return data;
  } catch {
    return null;
  }
}

export function getLang() {
  return currentLang;
}

export function setLang(code) {
  if (!ALLOWED.includes(code)) return currentLang;
  currentLang = code;
  document.documentElement.lang = code;
  try {
    localStorage.setItem(LANG_KEY, code);
  } catch {
    /* ignore storage failures */
  }
  return currentLang;
}

export function toggleLang() {
  return setLang(currentLang === "en" ? "th" : "en");
}

export function t(key, vars) {
  const [section, field] = String(key).split(".");
  const pack = packs.get(currentLang) || packs.get("en") || {};
  const fallback = packs.get("en") || {};
  let text = pack?.[section]?.[field] ?? fallback?.[section]?.[field] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}

export function langLabel() {
  const pack = packs.get(currentLang);
  return pack?.meta?.label || currentLang.toUpperCase();
}

export function applyStaticI18n() {
  for (const el of document.querySelectorAll("[data-i18n]")) {
    el.textContent = t(el.dataset.i18n);
  }
  for (const el of document.querySelectorAll("[data-i18n-placeholder]")) {
    el.setAttribute("placeholder", t(el.dataset.i18nPlaceholder));
  }
  for (const el of document.querySelectorAll("[data-i18n-title]")) {
    el.setAttribute("title", t(el.dataset.i18nTitle));
  }
  const label = document.getElementById("lang-label");
  if (label) label.textContent = langLabel();
  const btn = document.getElementById("btn-lang");
  if (btn) {
    btn.title = t("actions.toggle_lang");
    btn.setAttribute("aria-label", t("actions.toggle_lang"));
  }
}
