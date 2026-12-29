import type { ClientSkin } from './client-skins'

export const APPEARANCE_STORAGE_KEYS = {
  shade: 'line-home-opacity',
  cardShade: 'line-home-card-opacity',
  subpageShade: 'line-home-subpage-opacity',
} as const

export const APPEARANCE_DEFAULTS = {
  shade: 0,
  cardShade: 58,
  subpageShade: 62,
} as const

export interface AppearanceValues {
  shade: number
  cardShade: number
  subpageShade: number
}

export function clampOpacity(value: unknown, fallback: number): number {
  const num = typeof value === 'number' ? value : Number(value)
  if (!Number.isFinite(num)) return fallback
  return Math.round(Math.min(100, Math.max(0, num)))
}

export function computeAppearanceCssVars(
  skin: ClientSkin,
  values: AppearanceValues,
): Record<string, string> {
  const shade = clampOpacity(values.shade, APPEARANCE_DEFAULTS.shade)
  const cardShade = clampOpacity(
    values.cardShade,
    APPEARANCE_DEFAULTS.cardShade,
  )
  const subpageShade = clampOpacity(
    values.subpageShade,
    APPEARANCE_DEFAULTS.subpageShade,
  )
  const cardBlur = Number(((cardShade / 100) * 10).toFixed(2))
  const subBlur = Number(((subpageShade / 100) * 12).toFixed(2))

  return {
    '--portrait': `url(${skin.art})`,
    '--faces': `url(${skin.faces})`,
    '--shade': String(shade / 100),
    '--card-alpha': `${cardShade}%`,
    '--card-blur': `${cardBlur}px`,
    '--sub-alpha': `${subpageShade}%`,
    '--sub-blur': `${subBlur}px`,
    '--sub-card': `color-mix(in srgb,var(--surface) ${subpageShade}%,transparent)`,
    '--sub-hover': `color-mix(in srgb,var(--hover) ${(subpageShade * 0.85).toFixed(2)}%,transparent)`,
    '--sub-veil': `color-mix(in srgb,var(--paper) ${(subpageShade * 0.65).toFixed(2)}%,transparent)`,
  }
}

/**
 * E2 · UI-04: Synchronizes active skin and all 3 opacity/blur variables onto the
 * document root (`:root` / `<html>`) so MUI Dialog, Menu, and Popover Portals
 * mounted under `document.body` inherit exact skin colors and `--sub-alpha` /
 * `--sub-blur` without cross-layer interference.
 */
export function syncAppearanceToRoot(
  rootElement: HTMLElement | null | undefined,
  skin: ClientSkin,
  values: AppearanceValues,
): Record<string, string> {
  const vars = computeAppearanceCssVars(skin, values)
  if (!rootElement) return vars
  rootElement.setAttribute('data-skin', skin.id)
  for (const [key, val] of Object.entries(vars)) {
    rootElement.style.setProperty(key, val)
  }
  return vars
}
