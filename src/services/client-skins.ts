import flowersFaces from '@/assets/image/line-home/flowers-faces.webp'
import flowers from '@/assets/image/line-home/flowers.webp'
import starsFaces from '@/assets/image/line-home/stars-faces.webp'
import stars from '@/assets/image/line-home/stars.webp'

export interface ClientSkinPalette {
  paper: string
  surface: string
  hover: string
  ink: string
  muted: string
  accent: string
  stroke: string
  up: string
  down: string
  warn: string
}

export interface ClientSkin {
  id: 'sun' | 'moon'
  mode: 'light' | 'dark'
  art: string
  faces: string
  palette: ClientSkinPalette
}

export const SKIN_STORAGE_KEY = 'line-home-skin'

export const CLIENT_SKINS: readonly ClientSkin[] = [
  {
    id: 'sun',
    mode: 'light',
    art: flowers,
    faces: flowersFaces,
    palette: {
      paper: '#edf4ff',
      surface: '#fbfcff',
      hover: '#e0edff',
      ink: '#182f54',
      muted: '#435b7a',
      accent: '#275cae',
      stroke: '#5a7fa234',
      up: '#026453',
      down: '#b1324f',
      warn: '#855007',
    },
  },
  {
    id: 'moon',
    mode: 'dark',
    art: stars,
    faces: starsFaces,
    palette: {
      paper: '#0b1b35',
      surface: '#142740',
      hover: '#264663',
      ink: '#eff7ff',
      muted: '#c1d8f0',
      accent: '#99d8ff',
      stroke: '#a5caef40',
      up: '#63eac6',
      down: '#ffa4b2',
      warn: '#ffce82',
    },
  },
] as const

export function defaultSkinForMode(mode: 'light' | 'dark'): ClientSkin {
  return CLIENT_SKINS.find((skin) => skin.mode === mode) ?? CLIENT_SKINS[0]
}

export function resolveClientSkin(
  skinId: string,
  fallbackMode: 'light' | 'dark' = 'light',
): ClientSkin {
  if (skinId === 'auto') return defaultSkinForMode(fallbackMode)
  return (
    CLIENT_SKINS.find((skin) => skin.id === skinId) ??
    defaultSkinForMode(fallbackMode)
  )
}
