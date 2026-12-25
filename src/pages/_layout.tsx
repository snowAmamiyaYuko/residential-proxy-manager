import { ThemeProvider } from '@mui/material'
import dayjs from 'dayjs'
import relativeTime from 'dayjs/plugin/relativeTime'
import { useCallback, useEffect, useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { Outlet, useLocation, useNavigate } from 'react-router'

import { BaseErrorBoundary } from '@/components/base'
import { resolveLineLabels } from '@/components/home/line-labels'
import { ClientFrame } from '@/components/layout/client-frame'
import { ClientNavigation } from '@/components/layout/client-navigation'
import { ClientFoot } from '@/components/layout/layout-traffic'
import { NoticeManager } from '@/components/layout/notice-manager'
import { ServiceMigrationDialog } from '@/components/layout/service-migration-dialog'
import { SysproxyPrivilegeDialog } from '@/components/layout/sysproxy-privilege-dialog'
import {
  WindowControls,
  WindowResizeHandles,
} from '@/components/layout/window-controller'
import { useI18n } from '@/hooks/use-i18n'
import { useVerge } from '@/hooks/use-verge'
import { useWindowDecorations } from '@/hooks/use-window'
import type { lines as english } from '@/locales/en/home.json'
import { useEventBus } from '@/services/bus'
import { handleNoticeMessage } from '@/services/notice-handlers'
import { ThemeModeContext, useThemeMode } from '@/services/states'

import {
  useCustomTheme,
  useLoadingOverlay,
  usePendingFailures,
} from './_layout/hooks'

import 'dayjs/locale/ar'
import 'dayjs/locale/de'
import 'dayjs/locale/es'
import 'dayjs/locale/fa'
import 'dayjs/locale/id'
import 'dayjs/locale/ja'
import 'dayjs/locale/ko'
import 'dayjs/locale/pt'
import 'dayjs/locale/ru'
import 'dayjs/locale/tr'
import 'dayjs/locale/vi'
import 'dayjs/locale/zh-cn'
import 'dayjs/locale/zh-tw'

dayjs.extend(relativeTime)

/**
 * App locale codes that differ from the Day.js bundle names. `dayjs.locale()`
 * keeps the previous locale when the name is unknown, so passing `jp` or
 * `zhtw` silently left relative timestamps in English.
 */
const DAYJS_LOCALE_ALIASES: Record<string, string> = {
  jp: 'ja',
  zh: 'zh-cn',
  zhtw: 'zh-tw',
}

/** Bundles imported above; languages without one (Tatar) fall back to English. */
const DAYJS_LOCALES = new Set([
  'ar',
  'de',
  'en',
  'es',
  'fa',
  'id',
  'ja',
  'ko',
  'pt',
  'ru',
  'tr',
  'vi',
  'zh-cn',
  'zh-tw',
])

const resolveDayjsLocale = (language: string) => {
  const locale = DAYJS_LOCALE_ALIASES[language] ?? language
  return DAYJS_LOCALES.has(locale) ? locale : 'en'
}

const Layout = () => {
  const mode = useThemeMode()
  const { i18n } = useTranslation()
  const text = resolveLineLabels(
    i18n.getResource(i18n.language, 'translation', 'home.lines') as
      | Partial<typeof english>
      | undefined,
  )
  const { theme } = useCustomTheme()
  const { verge, patchVerge } = useVerge()
  const { language } = verge ?? {}
  const { switchLanguage } = useI18n()
  const navigate = useNavigate()
  const location = useLocation()
  const themeReady = useMemo(() => Boolean(theme), [theme])
  const { decorated } = useWindowDecorations()

  useLoadingOverlay(themeReady)

  const handleNotice = useCallback(
    (payload: [string, string]) => {
      const [status, msg] = payload
      try {
        handleNoticeMessage(status, msg, (path, options) => {
          Promise.resolve(navigate(path, options)).catch(console.error)
        })
      } catch (error) {
        console.error('[通知处理] 失败:', error)
      }
    },
    [navigate],
  )

  useEventBus(handleNotice)
  usePendingFailures()

  useEffect(() => {
    if (language) {
      dayjs.locale(resolveDayjsLocale(language))
      void switchLanguage(language)
    }
  }, [language, switchLanguage])

  if (!themeReady) {
    return (
      <div
        style={{
          width: '100vw',
          height: '100vh',
          background: mode === 'light' ? '#fff' : '#181a1b',
          transition: 'background 0.2s',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          color: mode === 'light' ? '#333' : '#fff',
        }}
      ></div>
    )
  }

  return (
    <ThemeProvider theme={theme}>
      <ThemeModeContext value={theme.palette.mode}>
        <NoticeManager position={verge?.notice_position} />
        <ServiceMigrationDialog />
        <SysproxyPrivilegeDialog />
        {decorated === false && <WindowResizeHandles />}
        <ClientFrame
          text={text}
          baseMode={mode}
          onHome={() => void navigate('/')}
          onSelectSkin={(skin) => {
            if (verge?.theme_mode !== skin.mode) {
              void patchVerge({ theme_mode: skin.mode })
            }
          }}
          navigation={(close) => <ClientNavigation onClose={close} />}
          controls={
            <>
              {decorated === false && (
                <div className="client-controls">
                  <WindowControls />
                </div>
              )}
            </>
          }
          footer={<ClientFoot />}
        >
          <BaseErrorBoundary key={location.key}>
            <Outlet />
          </BaseErrorBoundary>
        </ClientFrame>
      </ThemeModeContext>
    </ThemeProvider>
  )
}

export default Layout
