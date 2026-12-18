import { use, useRef, useState } from 'react'

import { LineArchiveContext } from '@/hooks/use-line-archive'
import type { lines as LineStrings } from '@/locales/en/home.json'

import { LineDetails } from './line-details'

export function ArchiveTools({
  text: t,
  library,
  openLibrary,
}: {
  text: typeof LineStrings
  library: boolean
  openLibrary: () => void
}) {
  const { archive, reading, failed, choose, importFiles, refresh, forget } =
    use(LineArchiveContext)!
  const fileRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState('')
  const search = query.trim().toLowerCase()
  const lines = archive?.lines ?? []
  const current = lines.find((line) => line.key === selected)
  if (library) {
    const results = lines.filter((line) =>
      [line.location, line.ip, line.protocol].some((value) =>
        value.toLowerCase().includes(search),
      ),
    )
    return (
      <div className="line-home tool-history">
        {current ? (
          <LineDetails
            line={current}
            text={t}
            check={archive?.checks.find((check) => check.key === selected)}
            close={() => setSelected('')}
          />
        ) : (
          <>
            <div className="line-search">
              <input
                type="search"
                aria-label={t.locate}
                placeholder={t.locate}
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
              <span>
                {results.length} / {lines.length}
              </span>
            </div>
            {results.length ? (
              <div className="line-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{t.area}</th>
                      <th>{t.cachedIp}</th>
                      <th>{t.risk}</th>
                      <th>{t.speed} Mbps</th>
                      <th>{t.delay}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {results.map((line) => (
                      <tr key={line.key}>
                        <td>
                          <button
                            type="button"
                            onClick={() => setSelected(line.key)}
                          >
                            {line.location}
                          </button>
                        </td>
                        <td>{line.ip || '—'}</td>
                        <td>{line.risk ?? '—'}</td>
                        <td>{line.speed?.toFixed(1) ?? '—'}</td>
                        <td>
                          {line.delay === null ? '—' : line.delay + ' ms'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p>{t.noLines}</p>
            )}
          </>
        )}
      </div>
    )
  }
  return (
    <section className="tools-archive">
      <strong>{t.archive}</strong>
      <p>
        {archive
          ? t.favorites +
            ' · ' +
            lines.filter((line) => line.favorite).length +
            '　' +
            t.tested +
            ' · ' +
            lines.length
          : t.selectState}
      </p>
      <input
        ref={fileRef}
        hidden
        type="file"
        multiple
        onClick={(e) => {
          e.currentTarget.webkitdirectory = true
        }}
        onChange={(e) => {
          const input = e.currentTarget
          if (input.files?.length) void importFiles(input.files)
          input.value = ''
        }}
      />
      <div>
        <button
          type="button"
          disabled={reading}
          onClick={() => void choose(fileRef.current)}
        >
          {archive ? t.change : t.choose}
        </button>
        {refresh && (
          <button
            type="button"
            disabled={reading}
            onClick={() => void refresh()}
          >
            {t.refresh}
          </button>
        )}
        {archive && (
          <>
            <button
              type="button"
              onClick={() => {
                setSelected('')
                setQuery('')
                openLibrary()
              }}
            >
              {t.tested} · {t.locate}
            </button>
            <button type="button" disabled={reading} onClick={forget}>
              {t.disconnect}
            </button>
          </>
        )}
      </div>
      {reading && <p role="status">{t.loading}</p>}
      {failed && <p role="alert">{t.failedRead}</p>}
      {archive && (archive.unmatched > 0 || archive.unreadable > 0) && (
        <p role="alert">
          {t.badFiles} {archive.unreadable} · {t.partial} {archive.unmatched}
        </p>
      )}
    </section>
  )
}
