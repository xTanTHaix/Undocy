// =============================================================================
// UNDOCY STUDIO — Shared External Locale Lookup Helper
// Reads the single-source-of-truth i18n/en.json & i18n/th.json packs passed
// via StudioHostContext.locales (zero inline translations, zero innerHTML/eval).
// =============================================================================

import type { StudioLang, StudioLocalePacks } from "./types";

let registeredPacks: StudioLocalePacks | null = null;

/**
 * Register the host locale packs (bundled from `i18n/en.json` and `i18n/th.json`).
 * Safe to call on initial mount and whenever host context updates.
 */
export function registerStudioLocales(packs?: StudioLocalePacks | null): void {
  if (packs) {
    registeredPacks = packs;
  }
}

/**
 * Resolve a flat 2-level `section.key` entry for `lang` with optional `{var}` substitution.
 * Falls back to the English pack, then to the literal key if missing.
 */
export function st(
  lang: StudioLang,
  key: string,
  vars?: Record<string, string | number>,
  packsOverride?: StudioLocalePacks | null,
): string {
  const packs = packsOverride ?? registeredPacks;
  if (!packs) return key;
  const dot = key.indexOf(".");
  if (dot <= 0 || dot >= key.length - 1) return key;
  const section = key.slice(0, dot);
  const field = key.slice(dot + 1);
  const active = packs[lang] ?? packs.en;
  const fallback = packs.en;
  let template = active?.[section]?.[field] ?? fallback?.[section]?.[field] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      template = template.replaceAll(`{${k}}`, String(v));
    }
  }
  return template;
}
