import { alpha, createTheme, Theme as MuiTheme, Shadows } from '@mui/material'
import {
  getCurrentWebviewWindow,
  WebviewWindow,
} from '@tauri-apps/api/webviewWindow'
import { Theme as TauriOsTheme } from '@tauri-apps/api/window'
import { useEffect, useMemo, useRef } from 'react'

import { useLocalStorage } from '@/hooks/use-local-storage'
import { useVerge } from '@/hooks/use-verge'
import { defaultDarkTheme, defaultTheme } from '@/pages/_theme'
import {
  SKIN_STORAGE_KEY,
  defaultSkinForMode,
  resolveClientSkin,
} from '@/services/client-skins'
import { useSetThemeMode, useThemeMode } from '@/services/states'
import getSystem from '@/utils/get-system'

const CSS_INJECTION_SCOPE_ROOT = '[data-css-injection-root]'
const CSS_INJECTION_SCOPE_LIMIT =
  ':is(.monaco-editor .view-lines, .monaco-editor .view-line, .monaco-editor .margin, .monaco-editor .margin-view-overlays, .monaco-editor .view-overlays, .monaco-editor [class^="mtk"], .monaco-editor [class*=" mtk"])'
const TOP_LEVEL_AT_RULES = [
  '@charset',
  '@import',
  '@namespace',
  '@font-face',
  '@keyframes',
  '@counter-style',
  '@page',
  '@property',
  '@font-feature-values',
  '@color-profile',
]
let cssScopeSupport: boolean | null = null

const canUseCssScope = () => {
  if (cssScopeSupport !== null) {
    return cssScopeSupport
  }
  try {
    const testStyle = document.createElement('style')
    testStyle.textContent = '@scope (:root) { }'
    document.head.appendChild(testStyle)
    cssScopeSupport = !!testStyle.sheet?.cssRules?.length
    document.head.removeChild(testStyle)
  } catch {
    cssScopeSupport = false
  }
  return cssScopeSupport
}

const wrapCssInjectionWithScope = (css?: string) => {
  if (!css?.trim()) {
    return ''
  }
  const lowerCss = css.toLowerCase()
  const hasTopLevelOnlyRule = TOP_LEVEL_AT_RULES.some((rule) =>
    lowerCss.includes(rule),
  )
  if (hasTopLevelOnlyRule) {
    return null
  }
  const scopeRoot = CSS_INJECTION_SCOPE_ROOT
  const scopeLimit = `${CSS_INJECTION_SCOPE_LIMIT} > *`
  const scopedBlock = `@scope (${scopeRoot}) to (${scopeLimit}) {
${css}
}`
  return scopedBlock
}

/**
 * custom theme
 */
export const useCustomTheme = () => {
  const appWindow: WebviewWindow = useMemo(() => getCurrentWebviewWindow(), [])
  const { verge } = useVerge()
  const { theme_mode, theme_setting } = verge ?? {}
  const mode = useThemeMode()
  const setMode = useSetThemeMode()
  const userBackgroundImage = theme_setting?.background_image || ''
  const hasUserBackground = !!userBackgroundImage

  useEffect(() => {
    if (theme_mode === 'light' || theme_mode === 'dark') {
      setMode(theme_mode)
    }
  }, [theme_mode, setMode])

  useEffect(() => {
    if (theme_mode !== 'system') {
      return
    }

    let isMounted = true

    const timerId = setTimeout(() => {
      if (!isMounted) return
      appWindow
        .theme()
        .then((systemTheme) => {
          if (isMounted && systemTheme) {
            setMode(systemTheme)
          }
        })
        .catch((err) => {
          console.error('Failed to get initial system theme:', err)
        })
    }, 0)

    const unlistenPromise = appWindow.onThemeChanged(({ payload }) => {
      if (isMounted) {
        setMode(payload)
      }
    })

    return () => {
      isMounted = false
      clearTimeout(timerId)
      unlistenPromise
        .then((unlistenFn) => {
          if (typeof unlistenFn === 'function') {
            unlistenFn()
          }
        })
        .catch((err) => {
          console.error('Failed to unlisten from theme changes:', err)
        })
    }
  }, [theme_mode, appWindow, setMode])

  const [skin, setSkin] = useLocalStorage<string>(SKIN_STORAGE_KEY, 'auto')
  const activeSkin = resolveClientSkin(skin, mode)
  const paletteMode = activeSkin.mode
  const prevThemeModeRef = useRef(theme_mode)

  useEffect(() => {
    const previous = prevThemeModeRef.current
    prevThemeModeRef.current = theme_mode
    if (previous === undefined || previous === theme_mode) return
    if (theme_mode === 'system') {
      setSkin('auto')
    } else if (
      (theme_mode === 'light' || theme_mode === 'dark') &&
      activeSkin.mode !== theme_mode
    ) {
      setSkin(defaultSkinForMode(theme_mode).id)
    }
  }, [theme_mode, activeSkin.mode, setSkin])

  useEffect(() => {
    if (theme_mode === undefined) {
      return
    }

    if (skin === 'auto' && theme_mode === 'system') {
      appWindow.setTheme(null).catch((err) => {
        console.error(
          'Failed to set window theme to follow system (setTheme(null)):',
          err,
        )
      })
    } else {
      appWindow.setTheme(paletteMode as TauriOsTheme).catch((err) => {
        console.error(`Failed to set window theme to ${paletteMode}:`, err)
      })
    }
    if (getSystem() === 'macos') {
      appWindow.setBackgroundColor(activeSkin.palette.paper).catch((err) => {
        console.error('Failed to set window background:', err)
      })
    }
  }, [paletteMode, activeSkin.palette.paper, appWindow, skin, theme_mode])

  const theme = useMemo(() => {
    const resolvedMode = paletteMode
    const setting = theme_setting || {}
    const dt = resolvedMode === 'light' ? defaultTheme : defaultDarkTheme
    const sp = activeSkin.palette
    let muiTheme: MuiTheme

    try {
      muiTheme = createTheme({
        breakpoints: {
          values: { xs: 0, sm: 650, md: 900, lg: 1200, xl: 1536 },
        },
        palette: {
          mode: resolvedMode,
          primary: { main: setting.primary_color || sp.accent },
          secondary: { main: setting.secondary_color || dt.secondary_color },
          info: { main: setting.info_color || sp.accent },
          error: { main: setting.error_color || sp.down },
          warning: { main: setting.warning_color || sp.warn },
          success: { main: setting.success_color || sp.up },
          text: {
            primary: setting.primary_text || sp.ink,
            secondary: setting.secondary_text || sp.muted,
          },
          background: {
            paper: sp.surface,
            default: sp.paper,
          },
        },
        shadows: Array(25).fill('none') as Shadows,
        typography: {
          fontFamily: setting.font_family
            ? `${setting.font_family}, ${dt.font_family}`
            : dt.font_family,
        },
      })
    } catch (e) {
      console.error('Error creating MUI theme, falling back to defaults:', e)
      muiTheme = createTheme({
        breakpoints: {
          values: { xs: 0, sm: 650, md: 900, lg: 1200, xl: 1536 },
        },
        palette: {
          mode: resolvedMode,
          primary: { main: sp.accent },
          secondary: { main: dt.secondary_color },
          info: { main: sp.accent },
          error: { main: sp.down },
          warning: { main: sp.warn },
          success: { main: sp.up },
          text: { primary: sp.ink, secondary: sp.muted },
          background: {
            paper: sp.surface,
            default: sp.paper,
          },
        },
        typography: { fontFamily: dt.font_family },
      })
    }

    const rootEle = document.documentElement
    if (rootEle) {
      const backgroundColor = sp.paper
      const selectColor = sp.hover
      const scrollColor = resolvedMode === 'light' ? '#90939980' : '#555555'
      const dividerColor = sp.stroke
      rootEle.style.setProperty('--divider-color', dividerColor)
      rootEle.style.setProperty('--background-color', backgroundColor)
      rootEle.style.setProperty('--selection-color', selectColor)
      rootEle.style.setProperty('--scroller-color', scrollColor)
      rootEle.style.setProperty('--primary-main', muiTheme.palette.primary.main)
      rootEle.style.setProperty(
        '--background-color-alpha',
        alpha(muiTheme.palette.primary.main, 0.1),
      )
      rootEle.style.setProperty('--window-border-color', sp.stroke)
      rootEle.style.setProperty('--scrollbar-bg', sp.paper)
      rootEle.style.setProperty(
        '--scrollbar-thumb',
        resolvedMode === 'light' ? '#a5bcd6' : '#3a597c',
      )
      rootEle.style.setProperty(
        '--user-background-image',
        hasUserBackground ? `url('${userBackgroundImage}')` : 'none',
      )
      rootEle.style.setProperty(
        '--background-blend-mode',
        setting.background_blend_mode || 'normal',
      )
      rootEle.style.setProperty(
        '--background-opacity',
        setting.background_opacity !== undefined
          ? String(setting.background_opacity)
          : '1',
      )
      rootEle.setAttribute('data-css-injection-root', 'true')
    }

    let styleElement = document.querySelector('style#verge-theme')
    if (!styleElement) {
      styleElement = document.createElement('style')
      styleElement.id = 'verge-theme'
      document.head.appendChild(styleElement!)
    }

    if (styleElement) {
      let scopedCss: string | null = null
      if (canUseCssScope() && setting.css_injection) {
        scopedCss = wrapCssInjectionWithScope(setting.css_injection)
      }
      const effectiveInjectedCss = scopedCss ?? setting.css_injection ?? ''
      const globalStyles = `
        /* 修复滚动条样式 */
        ::-webkit-scrollbar {
          width: 8px;
          height: 8px;
          background-color: var(--scrollbar-bg);
        }
        ::-webkit-scrollbar-thumb {
          background-color: var(--scrollbar-thumb);
          border-radius: 4px;
        }
        ::-webkit-scrollbar-thumb:hover {
          background-color: ${resolvedMode === 'light' ? '#7ea0c4' : '#4f7399'};
        }

        /* 背景图处理 */
        body {
          font-family: ${dt.font_family};
          background-color: var(--background-color);
          ${
            hasUserBackground
              ? `
            background-image: var(--user-background-image);
            background-size: cover;
            background-position: center;
            background-attachment: fixed;
            background-blend-mode: var(--background-blend-mode);
            opacity: var(--background-opacity);
          `
              : ''
          }
        }

        /* 修复可能的白色边框 */
        .MuiPaper-root {
          border-color: var(--window-border-color) !important;
        }

        /* 确保模态框、菜单与弹出层跟随当前皮肤与二级页透明度/模糊滑块（通过 :root 继承 --sub-alpha / --sub-blur） */
        .MuiDialog-paper,
        .MuiMenu-paper,
        .MuiPopover-paper {
          background-color: var(--sub-card, color-mix(in srgb, ${sp.surface} var(--sub-alpha, 62%), transparent)) !important;
          backdrop-filter: blur(var(--sub-blur, 7.44px));
          border-radius: 14px !important;
          border: 1px solid color-mix(in srgb, var(--stroke, ${sp.stroke}) 65%, transparent) !important;
          color: var(--ink, ${sp.ink});
        }

        .MuiDialog-root .MuiBackdrop-root {
          background-color: color-mix(in srgb, #091c38 calc(var(--sub-alpha, 62%) * 0.42), transparent) !important;
          backdrop-filter: blur(calc(var(--sub-blur, 7.44px) * 0.35));
        }

        /* 仅屏蔽鼠标点击默认焦点框，保留键盘 :focus-visible 可达焦点环 */
        *:focus:not(:focus-visible) {
          outline: none !important;
        }
        :focus-visible {
          outline: 2px solid var(--accent, ${sp.accent}) !important;
          outline-offset: -2px;
        }
      `

      styleElement.innerHTML = effectiveInjectedCss + globalStyles
    }

    return muiTheme
  }, [
    activeSkin,
    paletteMode,
    theme_setting,
    userBackgroundImage,
    hasUserBackground,
  ])

  useEffect(() => {
    const id = setTimeout(() => {
      const dom = document.querySelector('#Gradient2')
      if (dom) {
        dom.innerHTML = `
        <stop offset="0%" stop-color="${theme.palette.primary.main}" />
        <stop offset="80%" stop-color="${theme.palette.primary.dark}" />
        <stop offset="100%" stop-color="${theme.palette.primary.dark}" />
        `
      }
    }, 0)
    return () => clearTimeout(id)
  }, [theme.palette.primary.main, theme.palette.primary.dark])

  return { theme }
}
