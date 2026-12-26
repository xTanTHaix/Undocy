import fs from "node:fs";
import path from "node:path";
import { buildSync } from "esbuild";

const root = import.meta.dirname;
const repoRoot = path.resolve(root, "..");
const distDir = path.join(root, "dist");
const outHtml = path.join(distDir, "hub.html");
const cssPath = path.join(root, "src", "styles.css");
const studioCssPath = path.join(root, "src", "studio", "studio.css");
const entryPath = path.join(root, "src", "app.ts");
const logoPath = path.join(root, "assets", "logo-128.png");
const searchIconPath = path.join(root, "assets", "search-magnifier.png");
const reviewWrenchPath = path.join(root, "assets", "review-wrench.png");
const cardStudioBookPath = path.join(root, "assets", "card-studio-book.png");
const lockIconPath = path.join(root, "assets", "nav-security.png");
const navIconsDir = path.join(root, "assets", "nav");
const healthIconsDir = path.join(root, "assets", "health");
const playerAssetsDir = path.join(root, "assets", "player");
const mascotSleepPath = path.join(root, "assets", "mascot-sleep.png");
const dogDeleteConfirmPath = path.join(root, "assets", "dog-delete-confirm.png");
const dogStarPath = path.join(root, "assets", "dog-star.png");
const dogInspectPath = path.join(root, "assets", "dog-inspect.png");
const clearPinsIconPath = path.join(root, "assets", "clear-pins.png");
const toolsDir = path.join(root, "src", "tools");
const toolIconsDir = path.join(root, "assets", "tools");
const repoIconsDir = path.join(root, "assets", "repo-icons");
const fontsDir = path.join(root, "assets", "fonts");
const i18nDir = path.join(repoRoot, "i18n");

// Inline Mitr (SIL OFL 1.1, Thai + Latin subsets) as base64 data URIs so it works 100% offline.
const fontManifest = JSON.parse(fs.readFileSync(path.join(fontsDir, "mitr-manifest.json"), "utf8"));
const mitrFontCss = fontManifest
  .map((entry) => {
    const b64 = fs.readFileSync(path.join(fontsDir, entry.file)).toString("base64");
    return `@font-face{font-family:"Mitr";font-style:normal;font-weight:${entry.weight};font-display:swap;src:url("data:font/woff2;base64,${b64}") format("woff2");unicode-range:${entry.unicodeRange};}`;
  })
  .join("\n");

const logoDataUri = `data:image/png;base64,${fs.readFileSync(logoPath).toString("base64")}`;
const searchIconUri = `data:image/png;base64,${fs.readFileSync(searchIconPath).toString("base64")}`;
const reviewWrenchUri = `data:image/png;base64,${fs.readFileSync(reviewWrenchPath).toString("base64")}`;
const cardStudioBookUri = `data:image/png;base64,${fs.readFileSync(cardStudioBookPath).toString("base64")}`;
const lockIconUri = `data:image/png;base64,${fs.readFileSync(lockIconPath).toString("base64")}`;
const mascotSleepUri = `data:image/png;base64,${fs.readFileSync(mascotSleepPath).toString("base64")}`;
const dogDeleteConfirmUri = `data:image/png;base64,${fs.readFileSync(dogDeleteConfirmPath).toString("base64")}`;
const dogStarUri = `data:image/png;base64,${fs.readFileSync(dogStarPath).toString("base64")}`;
const dogInspectUri = `data:image/png;base64,${fs.readFileSync(dogInspectPath).toString("base64")}`;
const clearPinsIconUri = `data:image/png;base64,${fs.readFileSync(clearPinsIconPath).toString("base64")}`;
const healthIcons = {
  unknown: `data:image/png;base64,${fs.readFileSync(path.join(healthIconsDir, "health-unknown.png")).toString("base64")}`,
  red: `data:image/png;base64,${fs.readFileSync(path.join(healthIconsDir, "health-red.png")).toString("base64")}`,
  orange: `data:image/png;base64,${fs.readFileSync(path.join(healthIconsDir, "health-orange.png")).toString("base64")}`,
  yellow: `data:image/png;base64,${fs.readFileSync(path.join(healthIconsDir, "health-yellow.png")).toString("base64")}`,
  green: `data:image/png;base64,${fs.readFileSync(path.join(healthIconsDir, "health-green.png")).toString("base64")}`,
};
const navIcons = {
  home: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-home.png")).toString("base64")}`,
  studio: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-studio.png")).toString("base64")}`,
  overview: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-overview.png")).toString("base64")}`,
  wiring: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-wiring.png")).toString("base64")}`,
  audit: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-audit.png")).toString("base64")}`,
  contracts: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-contracts.png")).toString("base64")}`,
  reports: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-reports.png")).toString("base64")}`,
  donate: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-donate.png")).toString("base64")}`,
  issues: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-issues.png")).toString("base64")}`,
  tools: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-tools.png")).toString("base64")}`,
  toggle: `data:image/png;base64,${fs.readFileSync(path.join(navIconsDir, "nav-toggle.png")).toString("base64")}`,
};
const toolsHtml = {
  "code-radar": fs.readFileSync(path.join(toolsDir, "docy-code-radar.html"), "utf8"),
};
const toolIcons = {
  "code-radar": `data:image/png;base64,${fs.readFileSync(path.join(toolIconsDir, "code-radar.png")).toString("base64")}`,
};
const repoIcons = Object.fromEntries(
  fs
    .readdirSync(repoIconsDir)
    .filter((f) => f.endsWith(".png"))
    .sort()
    .map((f) => [
      f.replace(/\.png$/i, ""),
      `data:image/png;base64,${fs.readFileSync(path.join(repoIconsDir, f)).toString("base64")}`,
    ]),
);
const playerAssets = {
  deck: `data:image/png;base64,${fs.readFileSync(path.join(playerAssetsDir, "turntable-deck.png")).toString("base64")}`,
  disc: `data:image/png;base64,${fs.readFileSync(path.join(playerAssetsDir, "turntable-disc-dog.png")).toString("base64")}`,
  tonearm: `data:image/png;base64,${fs.readFileSync(path.join(playerAssetsDir, "turntable-tonearm.png")).toString("base64")}`,
  fx: `data:image/png;base64,${fs.readFileSync(path.join(playerAssetsDir, "turntable-fx-notes.png")).toString("base64")}`,
};

const locales = {
  en: JSON.parse(fs.readFileSync(path.join(i18nDir, "en.json"), "utf8")),
  th: JSON.parse(fs.readFileSync(path.join(i18nDir, "th.json"), "utf8")),
};

fs.mkdirSync(distDir, { recursive: true });

const css = `${mitrFontCss}\n${fs.readFileSync(cssPath, "utf8")}\n${fs.readFileSync(studioCssPath, "utf8")}`;
const bundled = buildSync({
  entryPoints: [entryPath],
  bundle: true,
  write: false,
  format: "iife",
  minify: true,
  target: "es2022",
  define: {
    __UNDOCY_LOCALES__: JSON.stringify(locales),
    __UNDOCY_NAV_ICONS__: JSON.stringify(navIcons),
    __UNDOCY_HEALTH_ICONS__: JSON.stringify(healthIcons),
    __UNDOCY_PLAYER_ASSETS__: JSON.stringify(playerAssets),
    __UNDOCY_REVIEW_WRENCH__: JSON.stringify(reviewWrenchUri),
    __UNDOCY_CARD_STUDIO_BOOK__: JSON.stringify(cardStudioBookUri),
    __UNDOCY_LOCK_ICON__: JSON.stringify(lockIconUri),
    __UNDOCY_MASCOT_SLEEP__: JSON.stringify(mascotSleepUri),
    __UNDOCY_DOG_DELETE__: JSON.stringify(dogDeleteConfirmUri),
    __UNDOCY_DOG_STAR__: JSON.stringify(dogStarUri),
    __UNDOCY_DOG_INSPECT__: JSON.stringify(dogInspectUri),
    __UNDOCY_CLEAR_PINS__: JSON.stringify(clearPinsIconUri),
    __UNDOCY_TOOLS_HTML__: JSON.stringify(toolsHtml),
    __UNDOCY_TOOL_ICONS__: JSON.stringify(toolIcons),
    __UNDOCY_REPO_ICONS__: JSON.stringify(repoIcons),
  },
});

// Prevent accidental `</script` termination inside bundled strings.
const js = bundled.outputFiles[0].text.replace(/<\/script/gi, "<\\/script");
const safeCss = css.replace(/<\/style/gi, "<\\/style");

const html = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Undocy Hub</title>
<style>${safeCss}</style>
</head>
<body>
<div class="app" id="app">
  <header class="topbar">
    <span class="bp-corner tl" aria-hidden="true"></span>
    <span class="bp-corner tr" aria-hidden="true"></span>
    <span class="bp-corner bl" aria-hidden="true"></span>
    <span class="bp-corner br" aria-hidden="true"></span>
    <span class="bp-ruler-top" aria-hidden="true"></span>
    <span class="bp-ruler" aria-hidden="true"></span>
    <span class="bp-rail" aria-hidden="true"></span>
    <span class="bp-caliper" aria-hidden="true"></span>
    <span class="bp-xhair l" aria-hidden="true"></span>
    <span class="bp-xhair r" aria-hidden="true"></span>
    <div class="brand">
      <span class="brand-mark" aria-hidden="true">
        <img src="${logoDataUri}" alt="" class="brand-logo" width="44" height="44">
      </span>
      <div class="brand-wordmark">
        <span class="brand-name">Undocy</span>
        <span class="brand-ver mono" id="brand-ver">0.1.0</span>
      </div>
    </div>
    <span class="bp-tick" aria-hidden="true"></span>
    <select id="project-select" class="project-select" aria-label="Active project"></select>
    <div class="search-wrap" id="search-wrap">
      <div class="search-box">
        <img class="search-ico" src="${searchIconUri}" alt="" width="20" height="20" draggable="false" aria-hidden="true">
        <input id="global-search" class="search-input" type="search" autocomplete="off" spellcheck="false" placeholder="Search projects, files, symbols..." aria-label="Quick search">
        <button type="button" id="btn-search-clear" class="search-clear" aria-label="Clear search" hidden>×</button>
      </div>
      <div class="search-pop" id="search-pop" role="listbox" aria-label="Quick search results" hidden></div>
    </div>
    <span class="bp-datum" aria-hidden="true"></span>
    <span class="bp-tick bp-tick--r" aria-hidden="true"></span>
    <div class="topbar-actions">
      <button type="button" id="btn-lang" class="lang-btn" title="Switch language (EN / TH)" aria-label="Switch language">
        <svg class="lang-globe" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="9.2"/>
          <path d="M2.8 12h18.4"/>
          <path d="M12 2.8a14.5 14.5 0 0 1 0 18.4"/>
          <path d="M12 2.8a14.5 14.5 0 0 0 0 18.4"/>
        </svg>
        <span id="lang-label">EN</span>
      </button>
      <button type="button" id="btn-sfx" class="lang-btn sfx-btn" aria-pressed="true" data-sfx-state="on" title="Toggle sound effects (ON / OFF)" aria-label="Toggle sound effects">
        <svg class="sfx-ico sfx-ico--on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M11 5 6 9H3v6h3l5 4V5Z"/>
          <path d="M15.5 8.8a4.5 4.5 0 0 1 0 6.4"/>
          <path d="M18.6 6a8.5 8.5 0 0 1 0 12"/>
        </svg>
        <svg class="sfx-ico sfx-ico--off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M11 5 6 9H3v6h3l5 4V5Z"/>
          <path d="m16 9 5 6"/>
          <path d="m21 9-5 6"/>
        </svg>
        <span id="sfx-label">ON</span>
      </button>
      <button type="button" id="btn-theme" class="theme-switch" role="switch" aria-checked="false" data-theme-state="dark" title="Toggle dark / light theme" aria-label="Toggle dark or light theme">
        <span class="theme-switch__thumb">
          <canvas id="theme-switch-canvas" class="theme-switch__canvas" aria-hidden="true"></canvas>
        </span>
      </button>
      <button type="button" id="btn-refresh" class="icon-btn" title="Refresh hub" aria-label="Refresh">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 4v5h-5"/></svg>
      </button>
    </div>
  </header>
  <nav class="tabbar" id="tabbar" role="tablist" aria-label="Undocy sections"></nav>
  <main class="stage" id="stage" tabindex="-1"></main>
  <div class="toast-stack" id="toast-stack" aria-live="polite"></div>
</div>
<script>${js}</script>
</body>
</html>
`;

fs.writeFileSync(outHtml, html, "utf8");
console.log(`Built ${outHtml} (${Buffer.byteLength(html, "utf8")} bytes)`);
