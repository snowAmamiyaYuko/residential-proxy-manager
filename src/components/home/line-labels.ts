import { lines as englishLines } from '@/locales/en/home.json'

export type HomeLineLabels = typeof englishLines

export function resolveLineLabels(
  raw?: Partial<HomeLineLabels> | null,
): HomeLineLabels {
  if (!raw || typeof raw !== 'object') return englishLines
  const merged: Record<string, string> = { ...englishLines }
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === 'string' && value.length > 0) {
      merged[key] = value
    }
  }
  return merged as HomeLineLabels
}
