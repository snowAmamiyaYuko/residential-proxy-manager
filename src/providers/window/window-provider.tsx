import { getCurrentWindow } from '@tauri-apps/api/window'
import React, { useCallback, useEffect, useMemo, useState } from 'react'

import { getRuntimeCapabilities } from '@/services/runtime-capabilities'
import debounce from '@/utils/debounce'

import { WindowContext } from './window-context'

export const WindowProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const capabilities = getRuntimeCapabilities()
  const canControlWindow = capabilities.canControlWindow
  const currentWindow = useMemo(() => getCurrentWindow(), [])
  const [decorated, setDecorated] = useState<boolean | null>(
    canControlWindow ? null : true,
  )
  const [maximized, setMaximized] = useState<boolean | null>(
    canControlWindow ? null : false,
  )

  const close = useCallback(async () => {
    if (!canControlWindow) {
      window.close()
      return
    }
    // Delay one frame so the UI can clear :hover before the window hides.
    await new Promise((resolve) => setTimeout(resolve, 20))
    await currentWindow.close()
  }, [canControlWindow, currentWindow])
  const minimize = useCallback(async () => {
    if (!canControlWindow) return
    // Delay one frame so the UI can clear :hover before the window hides.
    await new Promise((resolve) => setTimeout(resolve, 10))
    await currentWindow.minimize()
  }, [canControlWindow, currentWindow])

  useEffect(() => {
    if (!canControlWindow) return
    let isUnmounted = false
    let lastWidth = -1
    let lastHeight = -1

    const checkMaximized = debounce(
      (event: { payload: { width: number; height: number } }) => {
        if (isUnmounted) return
        const { width, height } = event.payload
        if (width === lastWidth && height === lastHeight) return
        lastWidth = width
        lastHeight = height
        currentWindow.isMaximized().then(setMaximized).catch(console.warn)
      },
      300,
    )

    const unlistenPromise = currentWindow
      .onResized(checkMaximized)
      .catch(console.warn)

    return () => {
      isUnmounted = true
      unlistenPromise
        .then((unlisten) => unlisten?.())
        .catch((err) => console.warn('[WindowProvider] 清理监听器失败:', err))
    }
  }, [canControlWindow, currentWindow])

  const toggleMaximize = useCallback(async () => {
    if (!canControlWindow) return
    if (await currentWindow.isMaximized()) {
      await currentWindow.unmaximize()
      setMaximized(false)
    } else {
      await currentWindow.maximize()
      setMaximized(true)
    }
  }, [canControlWindow, currentWindow])

  const refreshDecorated = useCallback(async () => {
    if (!canControlWindow) {
      setDecorated(true)
      return true
    }
    const val = await currentWindow.isDecorated()
    setDecorated(val)
    return val
  }, [canControlWindow, currentWindow])

  const toggleDecorations = useCallback(async () => {
    if (!canControlWindow) return
    const currentVal = await currentWindow.isDecorated()
    await currentWindow.setDecorations(!currentVal)
    setDecorated(!currentVal)
  }, [canControlWindow, currentWindow])

  useEffect(() => {
    if (!canControlWindow) return
    refreshDecorated().catch(console.warn)
    currentWindow.setMinimizable?.(true).catch(console.warn)
  }, [canControlWindow, currentWindow, refreshDecorated])

  const contextValue = useMemo(
    () => ({
      decorated,
      maximized,
      toggleDecorations,
      minimize,
      close,
      toggleMaximize,
      currentWindow,
    }),
    [
      decorated,
      maximized,
      toggleDecorations,
      minimize,
      close,
      toggleMaximize,
      currentWindow,
    ],
  )

  return <WindowContext value={contextValue}>{children}</WindowContext>
}
