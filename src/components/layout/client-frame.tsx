import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from 'react'

import { ArchiveTools } from '@/components/home/archive-tools'
import { LineArchiveContext, useLineArchive } from '@/hooks/use-line-archive'
import { useLocalStorage } from '@/hooks/use-local-storage'
import type { lines as LineStrings } from '@/locales/en/home.json'
import {
  APPEARANCE_DEFAULTS,
  APPEARANCE_STORAGE_KEYS,
  clampOpacity,
  computeAppearanceCssVars,
  syncAppearanceToRoot,
} from '@/services/client-appearance'
import {
  CLIENT_SKINS,
  SKIN_STORAGE_KEY,
  resolveClientSkin,
  type ClientSkin,
} from '@/services/client-skins'

import './client-frame.scss'

type Labels = typeof LineStrings

interface FrameProps {
  children: ReactNode
  text: Labels
  baseMode?: 'light' | 'dark'
  navigation?: (close: () => void) => ReactNode
  controls?: ReactNode
  footer?: ReactNode
  onHome?: () => void
  onSelectSkin?: (skin: ClientSkin) => void
}

function Blossom() {
  return (
    <svg width="27" height="27" viewBox="0 0 32 32" aria-hidden="true">
      {[0, 72, 144, 216, 288].map((angle) => (
        <path
          key={angle}
          transform={'rotate(' + angle + ' 16 16)'}
          d="M16 17Q6 5 14 2L16 4L18 2Q26 5 16 17Z"
          fill="currentColor"
          fillOpacity="0.45"
          stroke="currentColor"
          strokeWidth="1.25"
        />
      ))}
      <circle cx="16" cy="16" r="3.3" fill="#f3bf66" />
    </svg>
  )
}

export function ClientFrame({
  children,
  text,
  controls,
  navigation,
  baseMode,
  footer,
  onHome,
  onSelectSkin,
}: FrameProps) {
  const [skinId, setSkin] = useLocalStorage<string>(SKIN_STORAGE_KEY, 'auto')
  const [opacity, setOpacity] = useLocalStorage<number>(
    APPEARANCE_STORAGE_KEYS.shade,
    APPEARANCE_DEFAULTS.shade,
  )
  const [cardOpacity, setCardOpacity] = useLocalStorage<number>(
    APPEARANCE_STORAGE_KEYS.cardShade,
    APPEARANCE_DEFAULTS.cardShade,
  )
  const [subpageOpacity, setSubpageOpacity] = useLocalStorage<number>(
    APPEARANCE_STORAGE_KEYS.subpageShade,
    APPEARANCE_DEFAULTS.subpageShade,
  )
  const session = useLineArchive()
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [open, setOpen] = useState(false)
  const [library, setLibrary] = useState(false)
  const skin = resolveClientSkin(skinId, baseMode)
  const selectSkin = (item: ClientSkin) => {
    setSkin(item.id)
    onSelectSkin?.(item)
  }
  const shade = clampOpacity(opacity, APPEARANCE_DEFAULTS.shade)
  const cardShade = clampOpacity(cardOpacity, APPEARANCE_DEFAULTS.cardShade)
  const subpageShade = clampOpacity(
    subpageOpacity,
    APPEARANCE_DEFAULTS.subpageShade,
  )
  const appearanceVars = useMemo(
    () => computeAppearanceCssVars(skin, { shade, cardShade, subpageShade }),
    [skin, shade, cardShade, subpageShade],
  )
  useEffect(() => {
    if (typeof document === 'undefined') return
    syncAppearanceToRoot(document.documentElement, skin, {
      shade,
      cardShade,
      subpageShade,
    })
  }, [skin, shade, cardShade, subpageShade])
  const closeTools = () => dialogRef.current?.close()
  const mark = (
    <>
      <Blossom />
      {text.title}
    </>
  )
  return (
    <div
      className="client-frame"
      data-skin={skin.id}
      style={appearanceVars as CSSProperties}
    >
      <div className="client-landscape" />
      <div className="client-tint" />
      <div className="client-portrait" />
      <header className="client-title" data-tauri-drag-region="true">
        {onHome ? (
          <button type="button" className="client-brand" onClick={onHome}>
            {mark}
          </button>
        ) : (
          <strong className="client-brand">{mark}</strong>
        )}
        <button
          type="button"
          className="client-tools"
          aria-haspopup="dialog"
          aria-expanded={open}
          onClick={() => {
            setOpen(true)
            dialogRef.current?.showModal()
          }}
        >
          {text.tools}
        </button>
        <div className="client-grip" data-tauri-drag-region="true" />
        <div className="client-skin" role="group" aria-label={text.skin}>
          {CLIENT_SKINS.map((item) => (
            <button
              type="button"
              key={item.id}
              aria-pressed={skin.id === item.id}
              onClick={() => selectSkin(item)}
              aria-label={text[item.id]}
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                {item.mode === 'dark' ? (
                  <path d="M20.5 14A9 9 0 0 1 10 3.5 9 9 0 1 0 20.5 14ZM17 3v5m-2.5-2.5h5" />
                ) : (
                  <>
                    <circle cx="12" cy="12" r="4" />
                    <path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5" />
                  </>
                )}
              </svg>
              <span>{text[item.id]}</span>
            </button>
          ))}
        </div>
        {controls}
      </header>
      <LineArchiveContext value={session}>
        <dialog
          ref={dialogRef}
          className="client-toolbox"
          aria-label={text.tools}
          onClose={() => {
            setOpen(false)
            setLibrary(false)
          }}
          onClick={(event) => {
            if (event.target === event.currentTarget) closeTools()
          }}
        >
          {open && (
            <div className="tools-content">
              <div className="tools-heading">
                <strong>{library ? text.tested : text.tools}</strong>
                {library && (
                  <button type="button" onClick={() => setLibrary(false)}>
                    ← {text.tools}
                  </button>
                )}
                <button
                  className="tools-close"
                  type="button"
                  onClick={closeTools}
                  aria-label={text.close}
                >
                  ×
                </button>
              </div>
              {!library && navigation?.(closeTools)}
              <ArchiveTools
                text={text}
                library={library}
                openLibrary={() => setLibrary(true)}
              />
              {!library && (
                <section className="tools-appearance">
                  {baseMode && (
                    <button
                      type="button"
                      className="skin-auto"
                      aria-pressed={skinId === 'auto'}
                      onClick={() =>
                        setSkin(skinId === 'auto' ? skin.id : 'auto')
                      }
                    >
                      {skinId === 'auto' ? '✓ ' : ''}
                      {text.followTheme}
                    </button>
                  )}
                  <label>
                    {text.shade}
                    <output>{shade}%</output>
                    <input
                      type="range"
                      min={0}
                      max={100}
                      step={1}
                      value={shade}
                      onChange={(e) => setOpacity(e.target.valueAsNumber)}
                    />
                  </label>
                  <label>
                    {text.cardShade}
                    <output>{cardShade}%</output>
                    <input
                      type="range"
                      min={0}
                      max={100}
                      step={1}
                      value={cardShade}
                      onChange={(e) => setCardOpacity(e.target.valueAsNumber)}
                    />
                  </label>
                  <label>
                    {text.subpageShade}
                    <output>{subpageShade}%</output>
                    <input
                      type="range"
                      min={0}
                      max={100}
                      step={1}
                      value={subpageShade}
                      onChange={(e) =>
                        setSubpageOpacity(e.target.valueAsNumber)
                      }
                    />
                  </label>
                </section>
              )}
            </div>
          )}
        </dialog>
        <main className="client-body">{children}</main>
      </LineArchiveContext>
      <footer className="client-foot">
        {footer ?? (
          <>
            <span>OpenVPN Portable</span>
            <span>{text.readOnly}</span>
          </>
        )}
      </footer>
    </div>
  )
}
