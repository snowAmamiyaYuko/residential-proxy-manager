import { createElement, type ContextType } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

import type { useHomeChain } from '@/hooks/use-home-chain'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import { traceEffectiveMatchPath } from '@/services/home-chain'
import { supportedLanguages } from '@/services/i18n'

import { LineDashboard } from './line-dashboard'
import { resolveLineLabels } from './line-labels'

const localeHomeModules = import.meta.glob<{
  lines?: Record<string, string>
  default?: { lines?: Record<string, string> }
}>('../../locales/*/home.json', { eager: true })

function makeView(
  groups: Array<{ name: string; now: string; members: string[] }>,
) {
  return {
    groups: groups.map((g) => ({
      name: g.name,
      type: 'Selector',
      now: g.now,
      members: g.members.map((m) => ({ name: m, kind: 'node' })),
    })),
    records: {},
  } as unknown as Parameters<typeof traceEffectiveMatchPath>[0]['view']
}

function makeChain(
  routeStatus: ReturnType<typeof traceEffectiveMatchPath>,
): ReturnType<typeof useHomeChain> {
  return {
    front: 'HK-01',
    exit: 'Tokyo',
    groupName: 'Beta',
    routeStatus,
    enableDefaultRoute: vi.fn(),
    choices: [],
    blocked: undefined,
    pending: false,
    choose: vi.fn(),
    result: undefined,
    advanced: false,
    clearResult: vi.fn(),
    ips: ['198.51.100.10', '203.0.113.20'],
    latency: 82,
  }
}

const archiveCtxValue = {
  archive: undefined,
  discovered: undefined,
  clearDiscovered: vi.fn(),
  reading: false,
  failed: false,
  mounted: false,
  pick: vi.fn(),
  pickFiles: vi.fn(),
  refresh: vi.fn(),
  forget: vi.fn(),
} as unknown as NonNullable<ContextType<typeof LineArchiveContext>>

describe('LineDashboard multi-locale fallback (B3 · Round 18)', () => {
  it('renders cleanly across all 15 supported languages in both inactive and active MATCH route states', () => {
    const inactiveStatus = traceEffectiveMatchPath({
      view: makeView([
        { name: 'Alpha', now: 'JP-01', members: ['JP-01', 'DIRECT', 'Beta'] },
        {
          name: 'Beta',
          now: 'HK-01 -> Tokyo',
          members: ['DIRECT', 'HK-01', 'Tokyo'],
        },
      ]),
      rules: ['MATCH,Alpha'],
      targetGroup: 'Beta',
      mode: 'rule',
    })
    const activeStatus = traceEffectiveMatchPath({
      view: makeView([
        { name: 'Alpha', now: 'Beta', members: ['JP-01', 'DIRECT', 'Beta'] },
        {
          name: 'Beta',
          now: 'HK-01 -> Tokyo',
          members: ['DIRECT', 'HK-01', 'Tokyo'],
        },
      ]),
      rules: ['MATCH,Alpha'],
      targetGroup: 'Beta',
      mode: 'rule',
    })

    expect(supportedLanguages).toHaveLength(15)

    for (const lang of supportedLanguages) {
      const mod = localeHomeModules[`../../locales/${lang}/home.json`]
      expect(mod).toBeDefined()
      const rawLines = mod?.lines ?? mod?.default?.lines
      const resolved = resolveLineLabels(rawLines)

      // Preserve existing localized strings while filling missing keys from English
      if (rawLines?.active) {
        expect(resolved.active).toBe(rawLines.active)
      }
      expect(resolved.defaultRouteElsewhere).toContain('{group}')
      expect(resolved.enableDefaultRoute).toContain('{group}')

      // 1. Inactive MATCH route (`Alpha -> JP-01`, `Beta` configured):
      //    Must render without throwing (even when raw partial locale object is passed directly!),
      //    show target group + active path, and render a non-empty enable button.
      const inactiveHtml = renderToStaticMarkup(
        createElement(
          LineArchiveContext,
          { value: archiveCtxValue },
          createElement(LineDashboard, {
            text: rawLines as unknown as typeof resolved,
            runtime: {
              chain: makeChain(inactiveStatus),
              running: true,
              mode: resolved.modeRule,
              proxy: true,
              tun: false,
              onManage: vi.fn(),
            },
          }),
        ),
      )
      expect(inactiveHtml).toContain('Beta')
      expect(inactiveHtml).toContain('Alpha → JP-01')
      const expectedBtnText = resolved.enableDefaultRoute.replace(
        '{group}',
        'Beta',
      )
      expect(expectedBtnText.trim().length).toBeGreaterThan(0)
      expect(inactiveHtml).toContain(expectedBtnText)

      // 2. Active MATCH route (`Alpha -> Beta`):
      //    Must render cleanly and hide the inactive route prompt & enable button.
      const activeHtml = renderToStaticMarkup(
        createElement(
          LineArchiveContext,
          { value: archiveCtxValue },
          createElement(LineDashboard, {
            text: resolved,
            runtime: {
              chain: makeChain(activeStatus),
              running: true,
              mode: resolved.modeRule,
              proxy: true,
              tun: false,
              onManage: vi.fn(),
            },
          }),
        ),
      )
      expect(activeHtml).not.toContain(expectedBtnText)
      expect(activeHtml).not.toContain('Alpha → JP-01')
    }
  })
})
